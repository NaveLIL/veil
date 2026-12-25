//! Media commands are bound to the same foreground identity as text sends.
//! The WebView receives rendered pixels or a short-lived playback URL, never
//! a bearer token, a decryption key or a path to a recording.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use veil_store::models::MessageAttachment;

const SAMPLE_RATE: u32 = 16_000;
const MAX_PCM: usize = 120 * SAMPLE_RATE as usize * 2;
const MAX_FORWARD: u64 = 32 * 1024 * 1024;
const VOICE: &str = "Voice message.wav";

fn voice_wave(pcm: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    if pcm.len() > MAX_PCM.div_ceil(3) * 4 {
        return Err("Recording too long".into());
    }
    let mut data = Zeroizing::new(vec![0; 44]);
    STANDARD
        .decode_vec(pcm, &mut data)
        .map_err(|_| "Invalid audio samples")?;
    let length = data.len() - 44;
    if !(6400..=MAX_PCM).contains(&length) || !length.is_multiple_of(2) {
        return Err("Invalid voice length".into());
    }
    let header = &mut data[..44];
    header[..4].copy_from_slice(b"RIFF");
    header[4..8].copy_from_slice(&(36 + length as u32).to_le_bytes());
    header[8..16].copy_from_slice(b"WAVEfmt ");
    header[16..20].copy_from_slice(&16u32.to_le_bytes());
    header[20..24].copy_from_slice(&[1, 0, 1, 0]);
    header[24..28].copy_from_slice(&SAMPLE_RATE.to_le_bytes());
    header[28..32].copy_from_slice(&(2 * SAMPLE_RATE).to_le_bytes());
    header[32..36].copy_from_slice(&[2, 0, 16, 0]);
    header[36..40].copy_from_slice(b"data");
    header[40..44].copy_from_slice(&(length as u32).to_le_bytes());
    Ok(data)
}

pub(super) fn visible(
    state: &AppState,
    client: &VeilClient,
    chat: &str,
    id: &str,
) -> Result<(), String> {
    require_authenticated_conversation_origin(state, client, chat)?;
    require_conversation_crypto_available(state, chat)?;
    let db = client.db().ok_or("Missing local storage")?;
    db.require_direct_outgoing_allowed(chat)?;
    if !db.direct_message_visible(chat, id)?
        || (client.is_channel_conversation(chat)
            && !client.is_currently_authorized_sender(chat, &client.identity_key()?))
    {
        return Err("Media unavailable in this conversation".into());
    }
    Ok(())
}

// A mention names a member of the source group. Don't export their account
// identifier or create a notification in an unrelated conversation.
fn forwarded_text(mut text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    while let Some((before, after)) = text.split_once("<@") {
        result.push_str(before);
        if let Some(id) = after
            .get(..36)
            .filter(|_| after.as_bytes().get(36) == Some(&b'>'))
        {
            if id.bytes().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => c == b'-',
                _ => c.is_ascii_hexdigit(),
            }) {
                result.push_str("@member");
                text = &after[37..];
                continue;
            }
        }
        result.push_str("<@");
        text = after;
    }
    result.push_str(text);
    result
}

#[test]
fn forwards_omit_recipient_identifiers() {
    assert_eq!(
        forwarded_text("🎧 <@63a97fe7-345a-44e1-8d48-47613e66d070> <@hi>"),
        "🎧 @member <@hi>"
    );
}

fn forwardable(
    state: &AppState,
    client: &VeilClient,
    chat: &str,
    id: &str,
) -> Result<String, String> {
    visible(state, client, chat, id)?;
    let origin = authenticated_rest_binding(state)?
        .origin
        .canonical_server_origin();
    let row = client
        .db()
        .ok_or("Missing local storage")?
        .get_message_for_search(id, chat, &origin)?
        .ok_or("Message unavailable")?;
    if row.expires_at.is_some()
        || row
            .plaintext
            .starts_with(veil_store::db::circle::READ_PREFIX)
        || row
            .plaintext
            .starts_with(veil_store::db::messaging::RECEIPT_PREFIX)
    {
        return Err("This message cannot be forwarded".into());
    }
    Ok(row.plaintext)
}

// Only the SQLCipher queue contains recording data. A forward refers to
// an authenticated attachment and is re-checked on resume and publication.
#[derive(Serialize, Deserialize)]
pub(super) enum Memory {
    Voice(String),
    Forward {
        chat: String,
        id: String,
        ordinal: u8,
        media_id: String,
        name: String,
        mime: String,
    },
}
impl Drop for Memory {
    fn drop(&mut self) {
        if let Self::Voice(data) = self {
            data.zeroize()
        }
    }
}
impl Memory {
    pub(super) fn name(&self) -> &str {
        match self {
            Self::Voice(_) => VOICE,
            Self::Forward { name, .. } => name,
        }
    }
    pub(super) fn mime(&self) -> &str {
        match self {
            Self::Voice(_) => "audio/wav",
            Self::Forward { mime, .. } => mime,
        }
    }
    fn file(&self, state: &AppState, client: &VeilClient) -> Result<MessageAttachment, String> {
        let Self::Forward {
            chat,
            id,
            ordinal,
            media_id,
            name,
            mime,
        } = self
        else {
            return Err("Invalid file".into());
        };
        visible(state, client, chat, id)?;
        let a = attachment_queue::attachment(state, client, id, *ordinal)?;
        if &a.media_id != media_id
            || &a.file_name != name
            || &a.detected_mime != mime
            || !(1..=MAX_FORWARD).contains(&a.plaintext_size)
        {
            return Err("File changed".into());
        }
        Ok(a)
    }
    pub(super) fn revalidate(
        &self,
        state: &AppState,
        client: &VeilClient,
        text: &str,
    ) -> Result<(), String> {
        if let Self::Forward { chat, id, .. } = self {
            if forwarded_text(&forwardable(state, client, chat, id)?) != text {
                return Err("Original changed".into());
            }
            self.file(state, client)?;
        }
        Ok(())
    }
    pub(super) async fn read(
        &self,
        state: &AppState,
        binding: &RestBinding,
        token: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        require_confirmed_live_action_binding_current(state, binding)?;
        if let Self::Voice(pcm) = self {
            return voice_wave(pcm);
        }
        let a = {
            let client = state.client.lock().map_err(|e| e.to_string())?;
            self.file(state, &client)?
        };
        let meta = veil_uploads::EncryptedFileMeta {
            format_version: a.format_version,
            nonce_prefix: a.nonce_prefix,
            chunk_count: a.chunk_count,
            plaintext_size: a.plaintext_size,
            ciphertext_size: a.ciphertext_size,
        };
        let plan = veil_uploads::ciphertext_range_for_plaintext(&meta, 0, a.plaintext_size - 1)
            .map_err(|_| "Invalid attachment")?;
        let bytes = fetch_authenticated_ciphertext_range(
            state,
            &binding.origin.canonical_server_origin(),
            &a.media_id,
            token,
            a.ciphertext_size,
            plan.ciphertext_start,
            plan.ciphertext_end_inclusive,
        )
        .await?;
        require_confirmed_live_action_binding_current(state, binding)?;
        veil_uploads::decrypt_fetched_plaintext_range(&a.content_key, &meta, &plan, &bytes)
            .map(Zeroizing::new)
            .map_err(|_| "Attachment authentication failed".into())
    }
}

#[tauri::command]
pub(super) async fn send_voice_message(
    app: AppHandle,
    state: State<'_, AppState>,
    conversation_id: String,
    pcm: String,
    reply_to_id: Option<String>,
    expected_binding: ExpectedLiveActionBindingRequest,
    progress: attachment_transfer::ProgressChannel,
) -> Result<bool, String> {
    let binding = capture_expected_live_action_binding(
        &state,
        &expected_binding.expected_server_origin,
        &expected_binding.expected_binding_generation,
    )?;
    let item = Memory::Voice(pcm);
    if let Memory::Voice(samples) = &item {
        drop(voice_wave(samples)?);
    }
    let job = attachment_queue::Job::from_memory(
        &state,
        &binding,
        conversation_id,
        String::new(),
        reply_to_id,
        vec![item],
    )?;
    Ok(
        attachment_queue::enqueue(&app, &state, binding, job, progress)
            .await?
            .is_some(),
    )
}

#[tauri::command]
#[expect(clippy::too_many_arguments, reason = "Tauri IPC fields stay explicit")]
pub(super) async fn forward_message(
    app: AppHandle,
    state: State<'_, AppState>,
    conversation_id: String,
    source_id: String,
    message_id: String,
    expected_text: String,
    expected_files: Vec<String>,
    expected_binding: ExpectedLiveActionBindingRequest,
    progress: attachment_transfer::ProgressChannel,
) -> Result<bool, String> {
    if source_id == conversation_id {
        return Err("Choose a different chat".into());
    }
    let binding = capture_expected_live_action_binding(
        &state,
        &expected_binding.expected_server_origin,
        &expected_binding.expected_binding_generation,
    )?;
    let (text, files) = {
        let client = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(&state, &binding)?;
        let text = forwardable(&state, &client, &source_id, &message_id)?;
        let files = client
            .db()
            .ok_or("Missing database")?
            .get_message_attachments(&message_id)?;
        if text != expected_text || !files.iter().map(|f| &f.media_id).eq(expected_files.iter()) {
            return Err("Original message changed. Open it again.".into());
        }
        (forwarded_text(&text), files)
    };
    if files.is_empty() {
        if text.trim().is_empty() {
            return Err("Empty forward".into());
        }
        run_blocking_native_task("forward message", move || {
            send_message(
                app.state(),
                conversation_id,
                text,
                None,
                expected_binding.expected_server_origin,
                expected_binding.expected_binding_generation,
            )
            .map(|_| true)
        })
        .await
    } else {
        if files
            .iter()
            .try_fold(0u64, |sum, f| sum.checked_add(f.plaintext_size))
            .is_none_or(|n| n > MAX_FORWARD)
        {
            return Err("Forward up to 32 MiB at a time".into());
        }
        let items = files
            .into_iter()
            .map(|a| Memory::Forward {
                chat: source_id.clone(),
                id: message_id.clone(),
                ordinal: a.ordinal,
                media_id: a.media_id.clone(),
                name: a.file_name.clone(),
                mime: a.detected_mime.clone(),
            })
            .collect();
        let job = attachment_queue::Job::from_memory(
            &state,
            &binding,
            conversation_id,
            text,
            None,
            items,
        )?;
        Ok(
            attachment_queue::enqueue(&app, &state, binding, job, progress)
                .await?
                .is_some(),
        )
    }
}

#[tauri::command]
pub(super) fn close_media_source(state: State<'_, AppState>, url: String) -> Result<(), String> {
    let cap = url.rsplit('/').next().ok_or("Missing media session")?;
    if cap.len() != 64 || !cap.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid media session".into());
    }
    state
        .media_sessions
        .lock()
        .map_err(|e| e.to_string())?
        .remove(cap);
    Ok(())
}

#[test]
fn voice_samples_are_bounded_and_framed_natively() {
    let samples = vec![5; 6400];
    let wav = voice_wave(&STANDARD.encode(&samples)).unwrap();
    assert_eq!(&wav[44..], &samples);
    assert_eq!(&wav[8..12], b"WAVE");
    assert_eq!(infer::get(&wav).unwrap().mime_type(), "audio/x-wav");
    for n in [0, 6398, 6401, MAX_PCM + 2] {
        assert!(voice_wave(&STANDARD.encode(vec![0; n])).is_err())
    }
}
