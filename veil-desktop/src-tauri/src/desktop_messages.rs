use super::*;

pub(super) const SYNC_UNAVAILABLE: &str = "history transport unavailable after retries";

pub(super) fn with_conversation<T>(
    state: &AppState,
    conversation: &str,
    expected: ExpectedLiveActionBindingRequest,
    run: impl FnOnce(&veil_store::db::VeilDb, &str, &str) -> Result<T, String>,
) -> Result<T, String> {
    let binding = capture_confirmed_live_action_binding(state)?;
    validate_expected_live_action_binding(
        &binding,
        &expected.expected_server_origin,
        &expected.expected_binding_generation,
    )?;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    require_confirmed_live_action_binding_current(state, &binding)?;
    require_authenticated_conversation_origin(state, &client, conversation)?;
    let result = run(
        client.db().ok_or("database not initialized")?,
        &expected.expected_server_origin,
        &client.authenticated_user_id()?,
    )?;
    require_confirmed_live_action_binding_current(state, &binding)?;
    Ok(result)
}

#[tauri::command]
pub(super) fn room_activity(
    state: State<'_, AppState>,
    conversation_id: String,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<serde_json::Value, String> {
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, _| {
            require_conversation_crypto_available(&state, &conversation_id)?;
            let mode = db.room_alert_mode(origin, &conversation_id)?;
            let mut pins = Vec::new();
            for (id, actors) in db.room_pins(origin, &conversation_id)? {
                if let Some(message) = db.get_message_for_search(&id, &conversation_id, origin)? {
                    pins.push(serde_json::json!({"actors":actors,"message":renderer_message_json(message,origin)?}));
                }
            }
            Ok(serde_json::json!({"mode":mode,"pins":pins}))
        },
    )
}

#[tauri::command]
pub(super) fn set_room_alert_mode(
    state: State<'_, AppState>,
    conversation_id: String,
    mode: String,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<(), String> {
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, _| db.set_room_alert_mode(origin, &conversation_id, &mode),
    )
}

#[tauri::command]
pub(super) async fn save_composer_draft(
    state: State<'_, AppState>,
    conversation_id: String,
    text: String,
    reply_to_id: Option<String>,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<(), String> {
    let body = Zeroizing::new(text);
    require_unlocked(&state)?;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    require_session_still_unlocked(&state)?;
    let guard = state.draft_binding.lock().map_err(|e| e.to_string())?;
    let binding = guard.as_ref().ok_or("no confirmed draft origin")?;
    validate_expected_live_action_binding(
        binding,
        &expected_binding.expected_server_origin,
        &expected_binding.expected_binding_generation,
    )?;
    client.db().ok_or("database not initialized")?.save_draft(
        &expected_binding.expected_server_origin,
        &conversation_id,
        &body,
        reply_to_id.as_deref(),
    )
}

#[tauri::command]
pub(super) async fn load_composer_draft(
    state: State<'_, AppState>,
    conversation_id: String,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Option<serde_json::Value>, String> {
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, _| {
            let Some((text, reply)) = db.draft(origin, &conversation_id)? else {
                return Ok(None);
            };
            let preview = match reply {
                Some(id) => db
                    .get_message_for_search(&id, &conversation_id, origin)?
                    .map(|message| renderer_message_json(message, origin))
                    .transpose()?,
                None => None,
            };
            Ok(Some(serde_json::json!({"text":text,"reply":preview})))
        },
    )
}

#[tauri::command]
pub(super) async fn mark_visible_messages_read(
    state: State<'_, AppState>,
    conversation_id: String,
    ids: Vec<String>,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<(), String> {
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, _| {
            require_conversation_crypto_available(&state, &conversation_id)?;
            db.queue_visible_reads(origin, &conversation_id, &ids)
        },
    )
}

/// Receipt intents are committed with the inbound ratchet. Only release them
/// on the current confirmed Direct, through the same durable encrypted outbox.
pub(super) async fn flush_receipts(
    state: &AppState,
    client: &mut VeilClient,
    binding: &RestBinding,
) -> Result<(), String> {
    let origin = binding.origin.canonical_server_origin();
    let batches = client
        .db()
        .ok_or("database not initialized")?
        .pending_receipts(&origin)?;
    for (conversation, frame) in batches
        .into_iter()
        .filter(|(id, _)| !conversation_is_quarantined_fail_closed(state, id))
        .take(4)
    {
        require_confirmed_live_action_binding_current(state, binding)?;
        if client.is_channel_conversation(&conversation) {
            continue;
        }
        match client.enqueue_direct_text_v1(&conversation, &frame).await {
            Ok(_) => {}
            Err(veil_client::api::DirectSendErrorV1::Rejected(_)) => continue,
            Err(veil_client::api::DirectSendErrorV1::StorageUncertain(error)) => return Err(error),
        }
    }
    Ok(())
}

fn retryable_page_failure(error: &RestSendFailure) -> bool {
    match error {
        RestSendFailure::Transport(e) => e.is_timeout() || e.is_connect() || e.is_request(),
        RestSendFailure::InterruptedBody(_) => true,
        RestSendFailure::Http(status, _) => matches!(status.as_u16(), 408 | 502 | 503 | 504),
        RestSendFailure::Other(_) => false,
    }
}

// Re-sign each idempotent GET and retry the exact opaque cursor. Never skip a
// failed page or treat malformed/authentication failures as transient.
pub(super) fn sync_page(
    state: &AppState,
    user: &str,
    url: String,
) -> Result<serde_json::Value, String> {
    let binding = authenticated_rest_binding(state)?;
    let mut backoff = [350, 1000, 2500].into_iter();
    loop {
        if authenticated_rest_binding(state)? != binding {
            return Err("history binding changed".into());
        }
        let result = state.runtime.block_on(rest_send_json_with_expected_binding(
            state,
            reqwest::Method::GET,
            url.clone(),
            user,
            None,
            None,
        ));
        match result {
            Ok(value) => return Ok(value),
            Err(error) if retryable_page_failure(&error) => {
                let Some(delay) = backoff.next() else {
                    return Err(SYNC_UNAVAILABLE.into());
                };
                std::thread::sleep(Duration::from_millis(delay));
            }
            Err(RestSendFailure::Http(status, _)) if status.as_u16() == 429 => {
                return Err(SYNC_UNAVAILABLE.into())
            }
            Err(other) => return Err(other.detail()),
        }
    }
}

#[test]
fn page_retries_only_transient_failures() {
    for status in [400, 401, 403, 404, 408, 409, 413, 429, 502, 503, 504] {
        let error = RestSendFailure::Http(
            reqwest::StatusCode::from_u16(status).unwrap(),
            String::new(),
        );
        assert_eq!(
            retryable_page_failure(&error),
            matches!(status, 408 | 502 | 503 | 504)
        );
    }
    assert!(!retryable_page_failure(&RestSendFailure::Other(
        "invalid page".into()
    )));
}
