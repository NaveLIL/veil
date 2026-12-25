use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

fn current(state: &AppState, b: &RestBinding) -> Result<(String, String), String> {
    require_confirmed_live_action_binding_current(state, b)?;
    let c = state.client.lock().map_err(|e| e.to_string())?;
    Ok((
        c.authenticated_user_id()?.to_string(),
        hex::encode(c.device_id()),
    ))
}

async fn request(
    state: &AppState,
    b: &RestBinding,
    path: &[&str],
    body: Option<Value>,
) -> Result<Value, String> {
    let (uid, _) = current(state, b)?;
    let url = rest_api_url(&b.origin.canonical_server_origin(), path)?;
    let method = if body.is_some() {
        reqwest::Method::PUT
    } else {
        reqwest::Method::GET
    };
    let value = rest_send_json_for_binding(state, method, url, &uid, body, b).await?;
    require_confirmed_live_action_binding_current(state, b)?;
    Ok(value)
}

#[tauri::command]
pub(super) async fn account_security(
    state: State<'_, AppState>,
    expected_server_origin: String,
    expected_binding_generation: String,
) -> Result<Value, String> {
    let b = capture_expected_live_action_binding(
        &state,
        &expected_server_origin,
        &expected_binding_generation,
    )?;
    let (_, device) = current(&state, &b)?;
    let overview = request(&state, &b, &["v1", "account", "security"], None).await?;
    let (reads, verified) = state
        .client
        .lock()
        .map_err(|e| e.to_string())?
        .db()
        .ok_or("vault unavailable")?
        .desktop_privacy(&expected_server_origin)?;
    require_confirmed_live_action_binding_current(&state, &b)?;
    Ok(
        json!({"current":device,"devices":overview["devices"],"events":overview["events"],"privacy":overview["privacy"],"reads":reads,"verified":verified}),
    )
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    direct: String,
    circle: String,
    requests: bool,
    presence: bool,
    revision: u64,
}

#[tauri::command]
pub(super) async fn set_contact_policy(
    state: State<'_, AppState>,
    policy: Policy,
    expected_server_origin: String,
    expected_binding_generation: String,
) -> Result<Value, String> {
    let b = capture_expected_live_action_binding(
        &state,
        &expected_server_origin,
        &expected_binding_generation,
    )?;
    request(
        &state,
        &b,
        &["v1", "account", "privacy"],
        Some(json!(policy)),
    )
    .await
}

#[tauri::command]
pub(super) fn set_local_privacy(
    state: State<'_, AppState>,
    reads: bool,
    verified: bool,
    expected_server_origin: String,
    expected_binding_generation: String,
) -> Result<(), String> {
    let b = capture_expected_live_action_binding(
        &state,
        &expected_server_origin,
        &expected_binding_generation,
    )?;
    let c = state.client.lock().map_err(|e| e.to_string())?;
    require_confirmed_live_action_binding_current(&state, &b)?;
    c.db().ok_or("vault unavailable")?.save_desktop_privacy(
        &expected_server_origin,
        reads,
        verified,
    )
}

fn decode<const N: usize>(value: &Value) -> Result<[u8; N], String> {
    let bytes = STANDARD
        .decode(value.as_str().ok_or("missing device key")?)
        .map_err(|_| "invalid device key")?;
    bytes
        .try_into()
        .map_err(|_| "incorrect device key length".into())
}

#[tauri::command]
pub(super) async fn revoke_device(
    state: State<'_, AppState>,
    device: String,
    pin: String,
    expected_server_origin: String,
    expected_binding_generation: String,
) -> Result<(), String> {
    let b = capture_expected_live_action_binding(
        &state,
        &expected_server_origin,
        &expected_binding_generation,
    )?;
    let id = decode_lower_hex_fixed::<16>("device", &device)?;
    if current(&state, &b)?.1 == device {
        return Err("Use switch account on the current device".into());
    }
    if !configured_pin(&state) || !verify_pin_throttled(&state, pin).await? {
        return Err("Device PIN required".into());
    }
    let path = ["v1", "device-bindings", &device];
    let mut row = request(&state, &b, &path, None).await?;
    if row["device_id"] != device {
        return Err("Device mismatch".into());
    }
    let number = |key: &str| {
        row[key]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("Invalid binding number")
    };
    let old = veil_client::DeviceBindingPublicV1 {
        device_id: id,
        device_identity_key: decode(&row["device_identity_key"])?,
        device_signing_key: decode(&row["device_signing_key"])?,
        version: number("version")?,
        capabilities: number("capabilities")?,
        status: row["status"]
            .as_u64()
            .and_then(|s| u8::try_from(s).ok())
            .ok_or("Invalid device status")?,
        account_signature: decode(&row["account_signature"])?,
    };
    let revoked = {
        let c = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(&state, &b)?;
        c.revoke_other_device(old)?
    };
    row["version"] = json!(revoked.version.to_string());
    row["account_signature"] = json!(STANDARD.encode(revoked.account_signature));
    row["status"] = json!(revoked.status);
    let mut payload = row.clone();
    payload
        .as_object_mut()
        .ok_or("invalid binding")?
        .remove("device_id");
    let saved = request(&state, &b, &path, Some(payload)).await?;
    if row != saved {
        return Err("Device revocation was not confirmed".into());
    }
    Ok(())
}

// Check a few words locally. Never expose the stored phrase or report which word differed.
#[tauri::command]
pub(super) async fn check_backup(
    state: State<'_, AppState>,
    pin: String,
    positions: [usize; 3],
    words: [String; 3],
) -> Result<bool, String> {
    let epoch = state.session_epoch.load(Ordering::Acquire);
    let words = Zeroizing::new(words);
    require_unlocked(&state)?;
    if positions[2] >= 12
        || positions[0] >= positions[1]
        || positions[1] >= positions[2]
        || !configured_pin(&state)
        || !verify_pin_throttled(&state, pin).await?
    {
        return Err("Device PIN required".into());
    }
    let _transition = state.session_transition.lock().map_err(|e| e.to_string())?;
    require_session_still_unlocked(&state)?;
    if epoch != state.session_epoch.load(Ordering::Acquire) {
        return Err("Session changed".into());
    }
    let phrase = Zeroizing::new(keychain::get_seed(KEYCHAIN_ACCOUNT)?);
    let parts: Vec<_> = phrase.split_whitespace().collect();
    if parts.len() != 12 {
        return Err("Unexpected phrase length".into());
    }
    Ok(positions.iter().zip(words.iter()).fold(true, |ok, (i, w)| {
        ok & parts[*i].eq_ignore_ascii_case(w.trim())
    }))
}
