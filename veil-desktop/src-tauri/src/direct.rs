//! Bound Direct operations. Only public message fields and re-encoded thumbnails cross IPC.
use super::desktop_messages::with_conversation;
use super::*;
use serde_json::{json, Value};

pub(super) fn preferences_json(pref: veil_store::db::direct::Preferences) -> Value {
    json!({"mode":pref.mode,"blocked":pref.blocked,"pinned":pref.pinned})
}

#[tauri::command]
pub(super) fn set_direct_preference(
    state: State<'_, AppState>,
    conversation_id: String,
    peer_id: String,
    peer_key: String,
    action: String,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Value, String> {
    let key = decode_lower_hex_fixed::<32>("Direct identity", &peer_key)?;
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, _| {
            db.set_direct_preference(origin, &conversation_id, &peer_id, &key, &action)
                .map(preferences_json)
        },
    )
}

#[tauri::command]
pub(super) fn direct_marks(
    state: State<'_, AppState>,
    conversation_id: String,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Value, String> {
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, user| {
            require_conversation_crypto_available(&state, &conversation_id)?;
            Ok(json!(db.direct_marks(origin, &conversation_id, user)?))
        },
    )
}

#[tauri::command]
pub(super) fn save_direct_message(
    state: State<'_, AppState>,
    conversation_id: String,
    message_id: String,
    save: bool,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<(), String> {
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, _| {
            require_conversation_crypto_available(&state, &conversation_id)?;
            db.save_direct_message(origin, &conversation_id, &message_id, save)
        },
    )
}

#[tauri::command]
pub(super) async fn direct_library(
    state: State<'_, AppState>,
    conversation_id: String,
    tab: String,
    query: String,
    before: Option<String>,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Value, String> {
    let cursor = before
        .map(|v| v.parse::<i64>().map_err(|_| "Invalid library cursor"))
        .transpose()?;
    with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, user| {
            require_conversation_crypto_available(&state, &conversation_id)?;
            let page = db.direct_library(origin, &conversation_id, user, &tab, &query, cursor)?;
            let mut messages = Vec::new();
            for id in page.ids {
                if let Some(mut message) =
                    db.get_message_for_search(&id, &conversation_id, origin)?
                {
                    message.attachments = db.get_message_attachments(&id)?;
                    messages.push(renderer_message_json(message, origin)?);
                }
            }
            Ok(json!({"messages":messages,"next":page.next.map(|n|n.to_string())}))
        },
    )
}

fn thumbnail(bytes: &[u8], large: bool) -> Result<String, String> {
    use base64::Engine;
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| "Invalid photo")?;
    if !matches!(
        reader.format(),
        Some(image::ImageFormat::Jpeg | image::ImageFormat::Png | image::ImageFormat::WebP)
    ) {
        return Err("Unsupported photo".into());
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(6144);
    limits.max_image_height = Some(6144);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let (w, h) = reader.into_dimensions().map_err(|_| "Invalid dimensions")?;
    if u64::from(w) * u64::from(h) > 16_000_000 {
        return Err("Photo exceeds preview limits".into());
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| "Invalid photo")?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(64 * 1024 * 1024);
    limits.max_image_width = Some(6144);
    limits.max_image_height = Some(6144);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|_| "Unsupported or oversized photo")?;
    let (max_w, max_h) = if large { (2048, 2048) } else { (360, 264) };
    let image = if w > max_w || h > max_h {
        image.thumbnail(max_w, max_h)
    } else {
        image
    }
    .to_rgb8();
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 82)
        .encode_image(&image)
        .map_err(|_| "Preview failed")?;
    Ok(base64::engine::general_purpose::STANDARD.encode(jpeg))
}

#[tauri::command]
pub(super) async fn direct_thumbnail(
    state: State<'_, AppState>,
    conversation_id: String,
    message_id: String,
    ordinal: u8,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<String, String> {
    render_photo(
        state,
        conversation_id,
        message_id,
        ordinal,
        false,
        true,
        expected_binding,
    )
    .await
}

#[tauri::command]
pub(super) async fn preview_image(
    state: State<'_, AppState>,
    conversation_id: String,
    message_id: String,
    ordinal: u8,
    large: bool,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<String, String> {
    render_photo(
        state,
        conversation_id,
        message_id,
        ordinal,
        large,
        false,
        expected_binding,
    )
    .await
}

async fn render_photo(
    state: State<'_, AppState>,
    conversation_id: String,
    message_id: String,
    ordinal: u8,
    large: bool,
    direct_only: bool,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<String, String> {
    static PREVIEWS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _permit = PREVIEWS
        .acquire()
        .await
        .map_err(|_| "Preview unavailable")?;
    let binding = capture_expected_live_action_binding(
        &state,
        &expected_binding.expected_server_origin,
        &expected_binding.expected_binding_generation,
    )?;
    let origin = binding.origin.canonical_server_origin();
    {
        let client = state.client.lock().map_err(|e| e.to_string())?;
        media::visible(&state, &client, &conversation_id, &message_id)?;
    }
    let (attachment, user) = with_conversation(
        &state,
        &conversation_id,
        expected_binding,
        |db, origin, user| {
            require_conversation_crypto_available(&state, &conversation_id)?;
            if direct_only {
                db.direct_preferences(origin, &conversation_id)?;
            }
            db.require_direct_outgoing_allowed(&conversation_id)?;
            if !db.direct_message_visible(&conversation_id, &message_id)? {
                return Err("Photo unavailable".into());
            }
            let file = db
                .get_message_attachments(&message_id)?
                .into_iter()
                .find(|a| a.ordinal == ordinal)
                .ok_or("Missing photo")?;
            if !matches!(
                file.detected_mime.as_str(),
                "image/png" | "image/jpeg" | "image/webp"
            ) || !(1..=8 * 1024 * 1024).contains(&file.plaintext_size)
            {
                return Err("Preview unavailable".into());
            }
            Ok((file, user.to_string()))
        },
    )?;
    let token = attachment_token(&state, &user, &binding).await?;
    let meta = veil_uploads::EncryptedFileMeta {
        format_version: attachment.format_version,
        nonce_prefix: attachment.nonce_prefix,
        chunk_count: attachment.chunk_count,
        plaintext_size: attachment.plaintext_size,
        ciphertext_size: attachment.ciphertext_size,
    };
    let plan = veil_uploads::ciphertext_range_for_plaintext(&meta, 0, meta.plaintext_size - 1)
        .map_err(|_| "Invalid photo metadata")?;
    let ciphertext = fetch_authenticated_ciphertext_range(
        &state,
        &origin,
        &attachment.media_id,
        &token.token,
        meta.ciphertext_size,
        plan.ciphertext_start,
        plan.ciphertext_end_inclusive,
    )
    .await?;
    let bytes = veil_uploads::decrypt_fetched_plaintext_range(
        &attachment.content_key,
        &meta,
        &plan,
        &ciphertext,
    )
    .map_err(|_| "Photo authentication failed")?;
    let bytes = Zeroizing::new(bytes);
    let preview = tauri::async_runtime::spawn_blocking(move || thumbnail(&bytes, large))
        .await
        .map_err(|_| "Preview failed")??;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    require_confirmed_live_action_binding_current(&state, &binding)?;
    media::visible(&state, &client, &conversation_id, &message_id)?;
    let db = client.db().ok_or("database not initialized")?;
    db.require_direct_outgoing_allowed(&conversation_id)?;
    if !db.direct_message_visible(&conversation_id, &message_id)? {
        return Err("Photo unavailable".into());
    }
    Ok(preview)
}
