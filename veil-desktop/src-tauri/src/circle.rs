//! Circle operations are bound to the confirmed desktop session. Membership
//! changes re-read the authorized directory and never use renderer roles.
use super::*;
use serde_json::{json, Value};

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Peer {
    pub(super) user_id: String,
    pub(super) identity_key: String,
    pub(super) username: String,
}
impl Peer {
    pub(super) fn key(&self) -> Result<[u8; 32], String> {
        decode_lower_hex_fixed::<32>("Circle identity", &self.identity_key)
    }
    pub(super) fn matches(&self, members: &[Value]) -> bool {
        members
            .iter()
            .any(|m| m["user_id"] == self.user_id && m["identity_key"] == self.identity_key)
    }
}
pub(super) fn validate_initial_members(user: &str, members: &[Peer]) -> Result<Vec<Value>, String> {
    if !(1..=32).contains(&members.len()) {
        return Err("Select 1 to 32 contacts".into());
    }
    let mut users = std::collections::HashSet::new();
    let mut keys = std::collections::HashSet::new();
    let mut out = Vec::new();
    for p in members {
        decode_canonical_uuid("Circle member", &p.user_id)?;
        let key = p.key()?;
        if p.user_id == user || !users.insert(&p.user_id) || !keys.insert(key) {
            return Err("Duplicate Circle contact".into());
        }
        out.push(json!({"user_id":p.user_id,"identity_key":p.identity_key}));
    }
    Ok(out)
}

fn scope(
    state: &AppState,
    id: &str,
    expected: &ExpectedLiveActionBindingRequest,
) -> Result<(RestBinding, String), String> {
    let binding = capture_expected_live_action_binding(
        state,
        &expected.expected_server_origin,
        &expected.expected_binding_generation,
    )?;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    require_confirmed_live_action_binding_current(state, &binding)?;
    require_authenticated_conversation_origin(state, &client, id)?;
    if !client.db().ok_or("Missing database")?.is_circle(id)?
        || !client.is_currently_authorized_sender(id, &client.identity_key()?)
    {
        return Err("Circle membership unavailable".into());
    }
    Ok((binding, client.authenticated_user_id()?))
}

// The IPC send primitive can also be called outside the normal composer
// flow. Never rely on the renderer having refreshed membership before it.
pub(super) fn check_send(state: &AppState, binding: &RestBinding, id: &str) -> Result<(), String> {
    let user = {
        let client = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(state, binding)?;
        require_authenticated_conversation_origin(state, &client, id)?;
        if !client.db().ok_or("Missing database")?.is_circle(id)? {
            return Ok(());
        }
        client.authenticated_user_id()?
    };
    let roster = fetch_authenticated_device_directory(
        state,
        &binding.origin.canonical_server_origin(),
        &user,
        id,
        Some(binding),
    )?;
    require_confirmed_live_action_binding_current(state, binding)?;
    if !roster.ready
        || !roster.membership_ready
        || roster.membership_conversation_kind != Some(1)
        || !roster.membership_activated
    {
        return Err("Circle membership is not confirmed".into());
    }
    let client = state.client.lock().map_err(|e| e.to_string())?;
    require_confirmed_live_action_binding_current(state, binding)?;
    client.require_current_circle_roster(
        id,
        roster.roster_version,
        &roster.roster_commitment,
        roster.membership_epoch,
        &roster.membership_epoch_hash,
    )
}

fn load_profile(
    state: &AppState,
    id: &str,
    user: &str,
    binding: &RestBinding,
) -> Result<Value, String> {
    let url = rest_api_url(
        &binding.origin.canonical_server_origin(),
        &["v1", "groups", id, "circle"],
    )?;
    match state.runtime.block_on(rest_send_json_with_expected_binding(
        state,
        reqwest::Method::GET,
        url,
        user,
        None,
        Some(binding),
    )) {
        Ok(data)
            if data["conversation_id"] == id
                && data["version"] == 1
                && data["profile"]["name"].is_string() =>
        {
            Ok(data["profile"].clone())
        }
        Err(RestSendFailure::Http(status, _))
            if status.as_u16() == 404 || status.as_u16() == 405 =>
        {
            Ok(Value::Null)
        }
        Err(e) => Err(e.detail()),
        _ => Err("Invalid Circle profile".into()),
    }
}

pub(super) fn circle_profile(
    state: State<'_, AppState>,
    conversation_id: String,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Value, String> {
    let (binding, user) = scope(&state, &conversation_id, &expected_binding)?;
    let profile = load_profile(&state, &conversation_id, &user, &binding)?;
    require_confirmed_live_action_binding_current(&state, &binding)?;
    Ok(profile)
}

pub(super) fn circle_readers(
    state: State<'_, AppState>,
    conversation_id: String,
    ids: Vec<String>,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Vec<(String, String)>, String> {
    desktop_messages::with_conversation(&state, &conversation_id, expected_binding, |db, _, _| {
        require_conversation_crypto_available(&state, &conversation_id)?;
        Ok(db
            .circle_readers(&conversation_id, &ids)?
            .into_iter()
            .map(|(id, key)| (id, hex::encode(key)))
            .collect())
    })
}

pub(super) fn circle_visible(
    state: State<'_, AppState>,
    conversation_id: String,
    ids: Vec<String>,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<(), String> {
    let (binding, _) = scope(&state, &conversation_id, &expected_binding)?;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    require_confirmed_live_action_binding_current(&state, &binding)?;
    require_conversation_crypto_available(&state, &conversation_id)?;
    if client.sender_key_distribution_status(&conversation_id) != "ready" {
        return Err("Waiting for Circle keys".into());
    }
    let db = client.db().ok_or("Missing database")?;
    if !db
        .desktop_privacy(&binding.origin.canonical_server_origin())?
        .0
    {
        return Ok(());
    }
    let ids = db.circle_visible(&conversation_id, &client.identity_key()?, &ids)?;
    drop(client);
    if ids.is_empty() {
        return Ok(());
    }
    check_send(&state, &binding, &conversation_id)?;
    let mut client = state.client.lock().map_err(|e| e.to_string())?;
    require_conversation_crypto_available(&state, &conversation_id)?;
    if !client
        .db()
        .ok_or("Missing database")?
        .desktop_privacy(&binding.origin.canonical_server_origin())?
        .0
    {
        return Ok(());
    }
    for page in ids.chunks(48) {
        let body = format!("{}{}", veil_store::db::circle::READ_PREFIX, page.join(","));
        require_confirmed_live_action_binding_current(&state, &binding)?;
        state
            .runtime
            .block_on(client.send_message(&conversation_id, &body, None))?;
    }
    Ok(())
}

fn role(members: &[Value], id: &str) -> Result<u64, String> {
    members
        .iter()
        .find(|m| m["user_id"] == id)
        .and_then(|m| m["role"].as_u64())
        .filter(|r| *r <= 2)
        .ok_or("Invalid Circle role".into())
}

fn allowed(action: &str, actor: u64, other: Option<u64>) -> bool {
    match action {
        "profile" | "add" => actor >= 1,
        "leave" => actor < 2,
        "remove" => other.is_some_and(|r| actor > r),
        "promote" => actor == 2 && other == Some(0),
        "demote" => actor == 2 && other == Some(1),
        "transfer" => actor == 2 && matches!(other, Some(0 | 1)),
        _ => false,
    }
}

pub(super) fn circle_change(
    state: State<'_, AppState>,
    app: AppHandle,
    conversation_id: String,
    action: String,
    peer: Option<Peer>,
    profile: Option<Value>,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Value, String> {
    let id = &conversation_id;
    let _guard = state.connect_transition.lock().map_err(|e| e.to_string())?;
    let (binding, user) = scope(&state, id, &expected_binding)?;
    let origin = binding.origin.canonical_server_origin();
    let events = AuthenticatedEventAppHandle::new(app.clone(), binding.clone());
    let members = fetch_authorized_conversation_directory(
        &state,
        &origin,
        &user,
        id,
        Some(&binding),
        Some(&events),
    )?;
    let own = role(&members, &user)?;
    let target = peer.as_ref().map(|p| p.user_id.as_str()).unwrap_or(&user);
    let other = if matches!(action.as_str(), "leave" | "profile") {
        if peer.is_some() {
            return Err("Unexpected target".into());
        }
        None
    } else {
        let p = peer.as_ref().ok_or("Select a Circle contact")?;
        decode_canonical_uuid("Circle contact", target)?;
        p.key()?;
        if target == user {
            return Err("Cannot target yourself".into());
        }
        if action == "add" {
            if members.len() >= 33
                || members
                    .iter()
                    .any(|m| m["user_id"] == target || m["identity_key"] == p.identity_key)
            {
                return Err("Already in this Circle or Circle full".into());
            }
            let exact = search_user(state.clone(), origin.clone(), p.username.clone())?;
            if exact["user_id"] != target || exact["identity_key"] != p.identity_key {
                return Err("Identity changed".into());
            }
            None
        } else {
            if !p.matches(&members) {
                return Err("Circle membership changed".into());
            }
            Some(role(&members, target)?)
        }
    };
    if !allowed(&action, own, other) {
        return Err("Circle action not permitted".into());
    }
    let changes_keys = matches!(action.as_str(), "add" | "remove" | "leave" | "transfer");
    let advanced = matches!(
        action.as_str(),
        "transfer" | "profile" | "promote" | "demote"
    );
    if advanced && load_profile(&state, id, &user, &binding)?.is_null() {
        return Err("This node needs the Circle update".into());
    }
    require_confirmed_live_action_binding_current(&state, &binding)?;
    let call = |method, path: &[&str], body| -> Result<Value, String> {
        state.runtime.block_on(rest_send_json_for_binding(
            &state,
            method,
            rest_api_url(&origin, path)?,
            &user,
            body,
            &binding,
        ))
    };
    let key = peer.as_ref().map(|p| p.identity_key.as_str());
    let prepared = if action == "transfer" {
        require_conversation_crypto_available(&state, id)?;
        let parsed =
            fetch_authenticated_device_directory(&state, &origin, &user, id, Some(&binding))?;
        if !parsed.membership_ready || !parsed.ready || !parsed.membership_activated {
            return Err("Refresh Circle security first".into());
        }
        verify_device_directory_account_keys(
            &parsed,
            &pinned_account_directory_from_json(&members)?,
        )?;
        let chain = fetch_authenticated_membership_epoch_chain_v1(
            &state,
            &origin,
            &user,
            &origin,
            id,
            parsed.membership_epoch,
            parsed.membership_epoch_hash,
        )?;
        let client = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(&state, &binding)?;
        Some(client.prepare_circle_handoff(
            id,
            &chain.records.last().ok_or("Missing epoch")?.epoch,
            decode_canonical_uuid("new Circle owner", target)?,
        )?)
    } else {
        None
    };
    if changes_keys {
        invalidate_device_roster_for_binding(&state, id, Some(&binding))?;
    }
    match action.as_str() {
        "add" => {
            let out = call(
                reqwest::Method::POST,
                &["v1", "groups", id, "members"],
                Some(json!({"user_id":target,"identity_key":key})),
            )?;
            if out["status"] != "added" {
                return Err("Check Circle membership before retrying".into());
            }
        }
        "remove" | "leave" => {
            let out = call(
                reqwest::Method::DELETE,
                &["v1", "groups", id, "members", target],
                None,
            )?;
            if out["status"] != "removed" {
                return Err("Check Circle membership before retrying".into());
            }
        }
        "transfer" => submit_membership_epoch_v1(
            &state,
            &origin,
            &user,
            id,
            &prepared.ok_or("Missing handoff")?,
        )?,
        "profile" | "promote" | "demote" => {
            let body = if action == "profile" {
                json!({"action":action,"profile":profile.ok_or("Missing Circle profile")?})
            } else {
                json!({"action":action,"target":target,"identity_key":key})
            };
            let out = call(
                reqwest::Method::POST,
                &["v1", "groups", id, "circle"],
                Some(body),
            )?;
            if out["status"] != "updated" {
                return Err("Refresh this Circle before retrying".into());
            }
        }
        _ => return Err("Unknown Circle action".into()),
    }
    // A successful mutation must not become a second mutation if publication
    // or distribution is interrupted. Re-read the authoritative roster.
    if action == "leave" {
        let mut client = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(&state, &binding)?;
        client.clear_authorized_conversation_senders(id);
        return Ok(json!({"committed":true,"ready":false}));
    }
    let mut ready = true;
    if changes_keys {
        let refresh = (|| -> Result<(), String> {
            let rows = fetch_authorized_conversation_directory(
                &state,
                &origin,
                &user,
                id,
                Some(&binding),
                Some(&events),
            )?;
            if action == "add" && !peer.as_ref().is_some_and(|p| p.matches(&rows))
                || action == "remove" && rows.iter().any(|m| m["user_id"] == target)
                || action == "transfer" && role(&rows, target)? != 2
            {
                return Err("Circle membership changed".into());
            }
            let directory = pinned_account_directory_from_json(&rows)?;
            if !matches!(
                fetch_and_install_authenticated_device_directory(
                    &state,
                    &origin,
                    &user,
                    id,
                    &directory,
                    Some(&binding)
                )?,
                DeviceDirectoryInstallOutcome::Ready(_)
            ) {
                return Err("Circle owner must confirm this membership change".into());
            }
            distribute_pinned_sender_key(
                &state,
                id,
                SenderKeyDistributionPreparation::ReusePendingGeneration,
                Some(&binding),
            )?;
            Ok(())
        })();
        ready = refresh.is_ok();
        // The old roster was invalidated before the write. A newly verified
        // one may already be waiting for ACKs. Do not discard those ACKs.
    }
    Ok(json!({"committed":true,"ready":ready}))
}

// The existing native messaging stack uses a blocking bridge to its own
// runtime. Keep network waits, signature checks and SQLCipher off the UI
// thread. The inner functions recheck the IPC binding after scheduling.
pub(super) mod ipc {
    use super::*;
    #[tauri::command]
    pub(crate) async fn create_group(
        app: AppHandle,
        server_http_url: String,
        user_id: String,
        name: String,
        members: Vec<Peer>,
        expected_binding: ExpectedLiveActionBindingRequest,
    ) -> Result<String, String> {
        run_blocking_native_task("create_group", move || {
            super::create_group(
                app.state::<AppState>(),
                app.clone(),
                server_http_url,
                user_id,
                name,
                members,
                expected_binding,
            )
        })
        .await
    }

    #[tauri::command]
    pub(crate) async fn get_group_members(
        app: AppHandle,
        server_http_url: String,
        user_id: String,
        group_id: String,
        expected_server_origin: String,
        expected_binding_generation: String,
    ) -> Result<Vec<Value>, String> {
        run_blocking_native_task("get_group_members", move || {
            super::get_group_members(
                app.state::<AppState>(),
                app.clone(),
                server_http_url,
                user_id,
                group_id,
                expected_server_origin,
                expected_binding_generation,
            )
        })
        .await
    }

    #[tauri::command]
    pub(crate) async fn distribute_sender_key(
        app: AppHandle,
        server_http_url: String,
        user_id: String,
        conversation_id: String,
        expected_server_origin: String,
        expected_binding_generation: String,
    ) -> Result<u32, String> {
        run_blocking_native_task("distribute_sender_key", move || {
            super::distribute_sender_key(
                app.state::<AppState>(),
                app.clone(),
                server_http_url,
                user_id,
                conversation_id,
                expected_server_origin,
                expected_binding_generation,
            )
        })
        .await
    }

    #[tauri::command]
    pub(crate) async fn send_message(
        app: AppHandle,
        conversation_id: String,
        text: String,
        reply_to_id: Option<String>,
        expected_server_origin: String,
        expected_binding_generation: String,
    ) -> Result<MessageSendAcceptance, String> {
        run_blocking_native_task("send_message", move || {
            super::send_message(
                app.state::<AppState>(),
                conversation_id,
                text,
                reply_to_id,
                expected_server_origin,
                expected_binding_generation,
            )
        })
        .await
    }

    #[tauri::command]
    pub(crate) async fn circle_profile(
        app: AppHandle,
        conversation_id: String,
        expected_binding: ExpectedLiveActionBindingRequest,
    ) -> Result<Value, String> {
        run_blocking_native_task("circle_profile", move || {
            super::circle_profile(app.state::<AppState>(), conversation_id, expected_binding)
        })
        .await
    }

    #[tauri::command]
    pub(crate) async fn circle_change(
        app: AppHandle,
        conversation_id: String,
        action: String,
        peer: Option<Peer>,
        profile: Option<Value>,
        expected_binding: ExpectedLiveActionBindingRequest,
    ) -> Result<Value, String> {
        run_blocking_native_task("circle_change", move || {
            super::circle_change(
                app.state::<AppState>(),
                app.clone(),
                conversation_id,
                action,
                peer,
                profile,
                expected_binding,
            )
        })
        .await
    }

    #[tauri::command]
    pub(crate) async fn circle_visible(
        app: AppHandle,
        conversation_id: String,
        ids: Vec<String>,
        expected_binding: ExpectedLiveActionBindingRequest,
    ) -> Result<(), String> {
        run_blocking_native_task("circle_visible", move || {
            super::circle_visible(
                app.state::<AppState>(),
                conversation_id,
                ids,
                expected_binding,
            )
        })
        .await
    }

    #[tauri::command]
    pub(crate) async fn circle_readers(
        app: AppHandle,
        conversation_id: String,
        ids: Vec<String>,
        expected_binding: ExpectedLiveActionBindingRequest,
    ) -> Result<Vec<(String, String)>, String> {
        run_blocking_native_task("circle_readers", move || {
            super::circle_readers(
                app.state::<AppState>(),
                conversation_id,
                ids,
                expected_binding,
            )
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn circle_privileges_do_not_allow_peer_or_self_escalation() {
        assert!(allowed("leave", 0, None));
        assert!(!allowed("leave", 2, None));
        assert!(!allowed("remove", 1, Some(1)));
        assert!(allowed("remove", 1, Some(0)));
        for action in ["transfer", "promote", "demote"] {
            for target in [None, Some(0), Some(1), Some(2)] {
                assert!(!allowed(action, 1, target));
                assert!(!allowed(action, 0, target));
            }
            assert!(!allowed(action, 2, Some(2)));
        }
        assert!(!allowed("other", 2, None));
    }
    #[test]
    fn circle_selection_must_have_distinct_accounts_and_keys() {
        let p = |n, key: &str| Peer {
            user_id: format!("10000000-2222-4000-8000-{n:012}"),
            identity_key: key.repeat(32),
            username: "account".into(),
        };
        let id = p(0, "11").user_id;
        assert!(validate_initial_members(&id, &[]).is_err());
        assert!(validate_initial_members(&id, &[p(0, "11")]).is_err());
        assert!(validate_initial_members(&id, &[p(1, "22"), p(1, "33")]).is_err());
        assert!(validate_initial_members(&id, &[p(1, "22"), p(2, "22")]).is_err());
        assert!(validate_initial_members(&id, &[p(1, "22"), p(2, "33")]).is_ok());
    }
}
