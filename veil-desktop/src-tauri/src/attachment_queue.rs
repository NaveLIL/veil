//! A single runner owns a job from selection (or restoration) through commit.
//! The database stores intent, never an optimistic network offset. On restart
//! tus HEAD and authenticated cache chunks are the only offset authorities.
use super::*;
use attachment_transfer::ProgressChannel;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use veil_store::db::AttachmentQueue;
use veil_uploads::TusClient;

pub(super) type ActiveTransfers = Mutex<HashMap<String, Arc<Active>>>;

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Phase {
    #[default]
    Running,
    Paused,
    Cancelled,
    Committing,
}

#[derive(Default)]
pub(super) struct Active {
    phase: Mutex<Phase>,
    pub(super) percent: AtomicU64,
}

impl Active {
    pub(super) fn stopped(&self) -> bool {
        !self
            .phase
            .lock()
            .is_ok_and(|p| matches!(*p, Phase::Running | Phase::Committing))
    }

    pub(super) fn begin_commit(&self) -> bool {
        let Ok(mut phase) = self.phase.lock() else {
            return false;
        };
        if *phase != Phase::Running {
            return false;
        }
        *phase = Phase::Committing;
        true
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Status {
    Waiting,
    Running,
    Paused,
    Failed,
    Publishing,
    Confirm,
    Stopping,
    Cancelled,
}

/// This is the only part of an entry returned by list_attachment_transfers.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(super) struct Summary {
    id: String,
    name: String,
    upload: bool,
    conversation_id: Option<String>,
    group: bool,
    count: usize,
    index: usize,
    percent: u64,
    status: Status,
}

fn encode(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>, String> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(|_| "cannot encode attachment transfer".into())
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|_| "invalid attachment queue record".into())
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid attachment transfer id".into());
    }
    Ok(())
}

fn cache_path(state: &AppState, id: &str) -> Result<PathBuf, String> {
    validate_id(id)?;
    Ok(state
        .db_dir
        .join("transfer-cache")
        .join(format!("{id}.part")))
}

fn remove_cache(state: &AppState, id: &str) -> Result<(), String> {
    match std::fs::remove_file(cache_path(state, id)?) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot remove encrypted transfer cache".into()),
    }
}

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    file_id: String,
    key: [u8; 32],
    plan: veil_uploads::StreamingUploadPlan,
}

impl Drop for Checkpoint {
    fn drop(&mut self) {
        self.key.zeroize();
        self.plan.source_chunk_sha256.zeroize();
        self.plan.key_binding.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct Source {
    path: PathBuf,
    modified: std::time::SystemTime,
    size: u64,
    checkpoint: Option<Checkpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory: Option<media::Memory>,
}

impl Source {
    fn inspect(path: PathBuf) -> Result<Self, String> {
        let meta = std::fs::metadata(&path).map_err(|_| "attachment source unavailable")?;
        if !meta.is_file() || !path.is_absolute() || path.to_str().is_none() {
            return Err("invalid attachment source".into());
        }
        Ok(Self {
            path,
            size: meta.len(),
            memory: None,
            modified: meta
                .modified()
                .map_err(|_| "cannot verify attachment source")?,
            checkpoint: None,
        })
    }

    fn check(&self) -> Result<(), String> {
        if self.memory.is_some() {
            return Ok(());
        }
        let current = Self::inspect(self.path.clone())?;
        if current.modified != self.modified || current.size != self.size {
            return Err(
                "The original file changed. Cancel this transfer and select the file again.".into(),
            );
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum Recipient {
    Direct(String, Vec<u8>),
    Group(Option<[u8; 32]>, Vec<Vec<u8>>),
}

fn recipient(client: &VeilClient, conversation_id: &str) -> Result<Recipient, String> {
    if let Some((user, key)) = attachment_transfer::direct_peer(client, conversation_id)? {
        return Ok(Recipient::Direct(user, key));
    }
    let db = client.db().ok_or("database not initialized")?;
    let head = db
        .load_membership_epoch_head_v1(conversation_id)?
        .map(|head| head.epoch_hash);
    let mut identities: Vec<_> = db
        .get_group_members(conversation_id)?
        .into_iter()
        .map(|m| m.identity_key)
        .collect();
    identities.sort();
    Ok(Recipient::Group(head, identities))
}

#[derive(Serialize, Deserialize)]
pub(super) struct Upload {
    files: Vec<Source>,
    conversation_id: String,
    recipient: Recipient,
    text: String,
    reply_to_id: Option<String>,
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl Upload {
    fn validate(&self, state: &AppState, client: &VeilClient) -> Result<(), String> {
        require_conversation_crypto_available(state, &self.conversation_id)?;
        require_authenticated_conversation_origin(state, client, &self.conversation_id)?;
        client
            .db()
            .ok_or("database not initialized")?
            .require_direct_outgoing_allowed(&self.conversation_id)?;
        if self.recipient != recipient(client, &self.conversation_id)? {
            return Err(
                "The recipient or group changed. Check the chat before sending again.".into(),
            );
        }
        if let Some(reply) = &self.reply_to_id {
            require_persisted_message_conversation(client, reply, &self.conversation_id)?;
        }
        for source in &self.files {
            if let Some(memory) = &source.memory {
                memory.revalidate(state, client, &self.text)?;
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub(super) enum Job {
    Upload(Upload),
    Download {
        message_id: String,
        ordinal: u8,
        destination: PathBuf,
        media_id: String,
        file_name: String,
    },
}

impl Job {
    pub(super) fn from_memory(
        state: &AppState,
        binding: &RestBinding,
        conversation_id: String,
        text: String,
        reply_to_id: Option<String>,
        items: Vec<media::Memory>,
    ) -> Result<Self, String> {
        if items.is_empty() || items.len() > veil_client::attachments::MAX_ATTACHMENTS_PER_MESSAGE {
            return Err("Invalid media count".into());
        }
        let client = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(state, binding)?;
        let upload = Upload {
            recipient: recipient(&client, &conversation_id)?,
            files: items
                .into_iter()
                .map(|m| Source {
                    path: PathBuf::new(),
                    modified: std::time::UNIX_EPOCH,
                    size: 0,
                    checkpoint: None,
                    memory: Some(m),
                })
                .collect(),
            conversation_id,
            text,
            reply_to_id,
        };
        upload.validate(state, &client)?;
        Ok(Self::Upload(upload))
    }

    pub(super) fn upload(
        state: &AppState,
        binding: &RestBinding,
        conversation_id: String,
        text: String,
        reply_to_id: Option<String>,
        paths: Vec<PathBuf>,
    ) -> Result<Self, String> {
        if paths.is_empty() || paths.len() > veil_client::attachments::MAX_ATTACHMENTS_PER_MESSAGE {
            return Err("invalid number of attachments".into());
        }
        let files = paths
            .into_iter()
            .map(Source::inspect)
            .collect::<Result<_, _>>()?;
        let client = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(state, binding)?;
        Ok(Self::Upload(Upload {
            files,
            recipient: recipient(&client, &conversation_id)?,
            conversation_id,
            text,
            reply_to_id,
        }))
    }

    fn summary(&self) -> Result<Summary, String> {
        let (name, conversation_id, group, count) = match self {
            Self::Upload(upload) => (
                source_name(&upload.files[0])?,
                Some(upload.conversation_id.clone()),
                matches!(upload.recipient, Recipient::Group(..)),
                upload.files.len(),
            ),
            Self::Download { file_name, .. } => (file_name.clone(), None, false, 1),
        };
        Ok(Summary {
            id: hex::encode(rand::random::<[u8; 16]>()),
            name,
            upload: conversation_id.is_some(),
            conversation_id,
            group,
            count,
            index: 0,
            percent: 0,
            status: Status::Waiting,
        })
    }
}

fn source_name(source: &Source) -> Result<String, String> {
    if let Some(memory) = &source.memory {
        return Ok(memory.name().to_owned());
    }
    source
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| "invalid attachment name".into())
}

pub(super) fn attachment(
    state: &AppState,
    client: &VeilClient,
    message_id: &str,
    ordinal: u8,
) -> Result<veil_store::models::MessageAttachment, String> {
    let db = client.db().ok_or("database not initialized")?;
    let conversation_id = db
        .get_message_binding(message_id)?
        .ok_or("attachment message missing")?
        .0;
    require_authenticated_conversation_origin(state, client, &conversation_id)?;
    db.get_message_attachments(message_id)?
        .into_iter()
        .find(|a| a.ordinal == ordinal)
        .ok_or_else(|| "attachment is absent from encrypted local storage".into())
}

fn queue<'a>(
    client: &'a VeilClient,
    origin: &'a str,
    user: &'a str,
) -> Result<AttachmentQueue<'a>, String> {
    Ok(client
        .db()
        .ok_or("database not initialized")?
        .attachment_queue(origin, user))
}

fn checked_binding(
    state: &AppState,
    expected: ExpectedLiveActionBindingRequest,
) -> Result<RestBinding, String> {
    let binding = capture_confirmed_live_action_binding(state)?;
    validate_expected_live_action_binding(
        &binding,
        &expected.expected_server_origin,
        &expected.expected_binding_generation,
    )?;
    Ok(binding)
}

#[tauri::command]
pub(super) async fn list_attachment_transfers(
    state: State<'_, AppState>,
    expected_binding: ExpectedLiveActionBindingRequest,
) -> Result<Vec<Summary>, String> {
    let client = state.client.lock().map_err(|e| e.to_string())?;
    let binding = checked_binding(&state, expected_binding)?;
    let origin = binding.origin.canonical_server_origin();
    let user = client.authenticated_user_id()?;
    let db = queue(&client, &origin, &user)?;
    let rows = db.list()?;
    let active = state.active_transfers.lock().map_err(|e| e.to_string())?;
    let mut visible = Vec::with_capacity(rows.len());
    for (id, bytes) in rows {
        let mut summary: Summary = decode(&bytes)?;
        if summary.id != id {
            return Err("invalid transfer record".into());
        }
        if summary.status == Status::Cancelled {
            // A process exit between cancellation and closing the writer
            // must never leave an untracked partial or restart the job.
            if !active.contains_key(&id) && remove_cache(&state, &id).is_ok() {
                db.remove(&id)?;
            }
            continue;
        }
        if let Some(run) = active.get(&id) {
            summary.status = if run.stopped() {
                Status::Stopping
            } else {
                Status::Running
            };
            summary.percent = run.percent.load(Ordering::Acquire);
        } else if summary.group && summary.status == Status::Waiting {
            summary.status = Status::Confirm;
        }
        visible.push(summary);
    }
    Ok(visible)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Action {
    Pause,
    Cancel,
}

/// Stopping local work is also allowed while the transport is reconnecting.
/// The unlocked scope must still own the unguessable job id.
#[tauri::command]
pub(super) async fn control_attachment_transfer(
    state: State<'_, AppState>,
    id: String,
    action: Action,
    expected_server_origin: String,
    expected_user_id: String,
) -> Result<(), String> {
    validate_id(&id)?;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    let scope = state
        .attachment_session
        .lock()
        .map_err(|e| e.to_string())?
        .clone()
        .ok_or("attachment session unavailable")?;
    if !state.unlocked.load(Ordering::Acquire)
        || scope.origin.canonical_server_origin() != expected_server_origin
        || scope.user_id != expected_user_id
    {
        return Err("attachment session changed".into());
    }
    let db = queue(&client, &expected_server_origin, &scope.user_id)?;
    let mut summary: Summary = decode(&db.summary(&id)?)?;
    if summary.id != id || summary.status == Status::Cancelled {
        return Err("attachment transfer unavailable".into());
    }
    let active = state.active_transfers.lock().map_err(|e| e.to_string())?;
    let run = active.get(&id);
    let mut phase = run
        .map(|r| r.phase.lock())
        .transpose()
        .map_err(|e| e.to_string())?;
    if phase.as_deref() == Some(&Phase::Committing) {
        return Err("transfer is already finishing".into());
    }
    match action {
        Action::Cancel => {
            if summary.upload {
                db.remove(&id)?;
            } else {
                summary.status = Status::Cancelled;
                db.update(&id, &encode(&summary)?, Some(&[]))?;
                if run.is_none() {
                    remove_cache(&state, &id)?;
                    db.remove(&id)?;
                }
            }
            if let Some(ref mut p) = phase {
                **p = Phase::Cancelled;
            }
        }
        Action::Pause => {
            if summary.status == Status::Publishing {
                return Err("check delivery in the chat".into());
            }
            summary.status = Status::Paused;
            if let Some(r) = run {
                summary.percent = r.percent.load(Ordering::Acquire);
            }
            db.update(&id, &encode(&summary)?, None)?;
            if let Some(ref mut p) = phase {
                **p = Phase::Paused;
            }
        }
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Completed {
    pub sequence: Option<u64>,
    pub mime: Option<String>,
    conversation_id: Option<String>,
}

pub(super) async fn enqueue(
    app: &AppHandle,
    state: &AppState,
    binding: RestBinding,
    job: Job,
    progress: ProgressChannel,
) -> Result<Option<Completed>, String> {
    run(app, state, binding, Request::New(job), progress).await
}

#[tauri::command]
pub(super) async fn resume_attachment_transfer(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    automatic: bool,
    expected_binding: ExpectedLiveActionBindingRequest,
    progress: ProgressChannel,
) -> Result<Option<Completed>, String> {
    validate_id(&id)?;
    let binding = checked_binding(&state, expected_binding)?;
    run(
        &app,
        &state,
        binding,
        Request::Resume(id, automatic),
        progress,
    )
    .await
}

enum Request {
    New(Job),
    Resume(String, bool),
}

struct Lease<'a> {
    state: &'a AppState,
    id: String,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.state.active_transfers.lock() {
            active.remove(&self.id);
        }
    }
}

async fn run(
    app: &AppHandle,
    state: &AppState,
    binding: RestBinding,
    request: Request,
    progress: ProgressChannel,
) -> Result<Option<Completed>, String> {
    let origin = binding.origin.canonical_server_origin();
    let (mut transfer, mut summary, job, _lease) = {
        let client = state.client.lock().map_err(|e| e.to_string())?;
        let user = client.authenticated_user_id()?;
        let transfer = AttachmentTransfer::start(state, &binding, &user, progress)?;
        let db = queue(&client, &origin, &user)?;
        let mut active = state.active_transfers.lock().map_err(|e| e.to_string())?;
        let (summary, job) = match request {
            Request::New(job) => {
                let summary = job.summary()?;
                db.insert(&summary.id, &encode(&summary)?, &encode(&job)?)?;
                (summary, job)
            }
            Request::Resume(id, automatic) => {
                if active.contains_key(&id) {
                    return Ok(None);
                }
                let (bytes, payload) = db.load(&id)?;
                let mut summary: Summary = decode(&bytes)?;
                if summary.id != id
                    || matches!(summary.status, Status::Publishing | Status::Cancelled)
                {
                    return Err("check the chat before sending again".into());
                }
                if automatic && (summary.status != Status::Waiting || summary.group) {
                    return Ok(None);
                }
                let job = decode(&payload)?;
                summary.status = Status::Waiting;
                db.update(&id, &encode(&summary)?, None)?;
                (summary, job)
            }
        };
        transfer
            .active
            .percent
            .store(summary.percent, Ordering::Release);
        active.insert(summary.id.clone(), transfer.active.clone());
        let lease = Lease {
            state,
            id: summary.id.clone(),
        };
        (transfer, summary, job, lease)
    };
    transfer
        .notify(serde_json::json!({"stage":"Queued","percent":summary.percent,"entry":summary}));
    let result = execute(app, state, &binding, &mut transfer, &mut summary, job).await;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    let phase = *transfer.active.phase.lock().map_err(|e| e.to_string())?;
    if !summary.upload && (result.is_ok() || phase == Phase::Cancelled) {
        remove_cache(state, &summary.id)?;
    }
    if !transfer.same_session() {
        return Err("attachment session changed".into());
    }
    let db = queue(&client, &origin, &transfer.scope.user_id)?;
    if phase == Phase::Cancelled {
        if !summary.upload {
            db.remove(&summary.id)?;
        }
        return Ok(None);
    }
    if phase == Phase::Paused {
        // An in-flight PATCH or cache write may have finished after the
        // pause click. Keep the last confirmed percent with the file index.
        summary.status = Status::Paused;
        summary.percent = transfer.active.percent.load(Ordering::Acquire);
        db.update(&summary.id, &encode(&summary)?, None)?;
        transfer.notify(
            serde_json::json!({"stage":"Paused","percent":summary.percent,"entry":summary}),
        );
        return Ok(None);
    }
    if result.is_ok() {
        db.remove(&summary.id)?;
    } else if summary.status != Status::Publishing {
        summary.status = Status::Failed;
        summary.percent = transfer.active.percent.load(Ordering::Acquire);
        db.update(&summary.id, &encode(&summary)?, None)?;
    }
    result.map(Some)
}

fn checkpoint(
    state: &AppState,
    transfer: &AttachmentTransfer<'_>,
    summary: &Summary,
    job: Option<&Job>,
) -> Result<(), String> {
    let payload = job.map(encode).transpose()?;
    let client = state.client.lock().map_err(|e| e.to_string())?;
    if !transfer.same_session() {
        return Err("attachment session changed".into());
    }
    let origin = transfer.scope.origin.canonical_server_origin();
    let db = queue(&client, &origin, &transfer.scope.user_id)?;
    let mut saved = summary.clone();
    match *transfer.active.phase.lock().map_err(|e| e.to_string())? {
        Phase::Paused => {
            // A create response may arrive after the click. Keep the handle
            // and the pause together, without making the job runnable again.
            saved.status = Status::Paused;
            saved.percent = transfer.active.percent.load(Ordering::Acquire);
        }
        Phase::Cancelled => return Err("transfer cancelled".into()),
        _ => {}
    }
    db.update(
        &summary.id,
        &encode(&saved)?,
        payload.as_ref().map(|v| v.as_slice()),
    )
}

async fn execute(
    app: &AppHandle,
    state: &AppState,
    binding: &RestBinding,
    transfer: &mut AttachmentTransfer<'_>,
    summary: &mut Summary,
    mut job: Job,
) -> Result<Completed, String> {
    let origin = binding.origin.canonical_server_origin();
    let current = transfer.ready().await?;
    let user = transfer.scope.user_id.clone();
    let token = attachment_token(state, &user, &current).await?;
    let tus = TusClient::new(&origin, token.token.clone()).map_err(|e| e.to_string())?;
    transfer.ready().await?;
    match &mut job {
        Job::Download {
            message_id,
            ordinal,
            destination,
            media_id,
            ..
        } => {
            let attachment = {
                let client = state.client.lock().map_err(|e| e.to_string())?;
                let a = attachment(state, &client, message_id, *ordinal)?;
                if a.media_id != *media_id {
                    return Err("attachment changed".into());
                }
                a
            };
            if destination.exists() {
                return Err("The destination already exists. Choose a new file.".into());
            }
            let cache = cache_path(state, &summary.id)?;
            let dir = cache.parent().ok_or("missing transfer cache")?;
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| e.to_string())?;
            if dir.is_symlink() || cache.is_symlink() {
                return Err("invalid transfer cache location".into());
            }
            let metadata = veil_uploads::EncryptedFileMeta {
                format_version: attachment.format_version,
                nonce_prefix: attachment.nonce_prefix,
                chunk_count: attachment.chunk_count,
                plaintext_size: attachment.plaintext_size,
                ciphertext_size: attachment.ciphertext_size,
            };
            tus.download_to_cache(
                media_id,
                &attachment.content_key,
                &metadata,
                &cache,
                transfer,
            )
            .await
            .map_err(|e| format!("download attachment: {e}"))?;
            transfer.ready().await?;
            veil_uploads::decrypt_file_streaming(
                &attachment.content_key,
                &metadata,
                &cache,
                destination,
                transfer,
            )
            .await
            .map_err(|e| format!("save attachment: {e}"))?;
            let mime = infer::get_from_path(destination)
                .ok()
                .flatten()
                .map_or("application/octet-stream", |kind| kind.mime_type())
                .to_string();
            return Ok(Completed {
                sequence: None,
                mime: Some(mime),
                conversation_id: None,
            });
        }
        Job::Upload(upload) => {
            let client = state.client.lock().map_err(|e| e.to_string())?;
            upload.validate(state, &client)?;
        }
    }
    let mut outgoing = Vec::with_capacity(summary.count);
    for index in 0..summary.count {
        transfer.ready().await?;
        let Job::Upload(upload) = &mut job else {
            unreachable!()
        };
        let file = &mut upload.files[index];
        file.check()?;
        if summary.index != index {
            summary.percent = 0;
            transfer.active.percent.store(0, Ordering::Release);
        }
        summary.index = index;
        summary.name = source_name(file)?;
        transfer.notify(serde_json::json!({"stage":"Preparing","percent":0,"entry":summary}));
        let (local, memory) = if let Some(item) = &file.memory {
            let bytes = item.read(state, &current, &token.token).await?;
            (
                PreparedLocalAttachment {
                    source_path: PathBuf::new(),
                    file_name: item.name().to_owned(),
                    detected_mime: item.mime().to_owned(),
                    _sanitized_file: None,
                },
                Some(bytes),
            )
        } else {
            (
                run_blocking_native_task("prepare attachment", {
                    let path = file.path.clone();
                    move || prepare_local_attachment(path)
                })
                .await?,
                None,
            )
        };
        if file.checkpoint.is_none() {
            let mut key = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(key.as_mut());
            let plan = match &memory {
                Some(bytes) => veil_uploads::prepare_streaming_bytes(&key, bytes, transfer).await,
                None => {
                    veil_uploads::prepare_streaming_upload_with_control(
                        &key,
                        &local.source_path,
                        transfer,
                    )
                    .await
                }
            }
            .map_err(|e| format!("prepare encrypted upload: {e}"))?;
            file.check()?;
            transfer.ready().await?;
            // Never automatically replay an ambiguous resource creation.
            summary.status = Status::Failed;
            checkpoint(state, transfer, summary, None)?;
            transfer.ready().await?;
            let handle = tus
                .create_streaming_upload(&key, &plan, &veil_uploads::TusUploadInit::default())
                .await
                .map_err(|e| format!("create encrypted upload: {e}"))?;
            let Job::Upload(upload) = &mut job else {
                unreachable!()
            };
            upload.files[index].checkpoint = Some(Checkpoint {
                file_id: handle.file_id,
                key: *key,
                plan,
            });
            summary.status = Status::Waiting;
            checkpoint(state, transfer, summary, Some(&job))?;
        }
        let Job::Upload(upload) = &mut job else {
            unreachable!()
        };
        let saved = upload.files[index]
            .checkpoint
            .as_ref()
            .ok_or("missing upload plan")?;
        let handle = tus
            .resume_handle(&saved.file_id)
            .map_err(|e| e.to_string())?;
        match &memory {
            Some(bytes) => {
                tus.upload_bytes_streaming(&handle, &saved.key, &saved.plan, bytes, transfer)
                    .await
            }
            None => {
                tus.upload_file_streaming(
                    &handle,
                    &saved.key,
                    &saved.plan,
                    &local.source_path,
                    transfer,
                )
                .await
            }
        }
        .map_err(|e| format!("stream encrypted upload: {e}"))?;
        let meta = &saved.plan.metadata;
        outgoing.push(veil_client::attachments::OutgoingAttachmentV1 {
            media_id: handle.file_id,
            file_name: local.file_name,
            detected_mime: local.detected_mime,
            format_version: meta.format_version,
            nonce_prefix: meta.nonce_prefix,
            chunk_count: meta.chunk_count,
            plaintext_size: meta.plaintext_size,
            ciphertext_size: meta.ciphertext_size,
            content_key: saved.key,
        });
    }
    let publish_binding = transfer.ready().await?;
    let Job::Upload(final_upload) = job else {
        unreachable!()
    };
    if summary.group && &publish_binding != binding {
        return Err("Reconnected. Check group membership before resuming.".into());
    }
    let conversation_id = final_upload.conversation_id.clone();
    let id = summary.id.clone();
    let scope = transfer.scope.clone();
    let active = transfer.active.clone();
    let app = app.clone();
    let mut publishing = summary.clone();
    publishing.status = Status::Publishing;
    publishing.percent = 100;
    let sequence = run_blocking_native_task("finalize encrypted attachment message", move || {
        let state = app.state::<AppState>();
        if final_upload
            .text
            .starts_with(veil_store::db::circle::READ_PREFIX)
        {
            return Err("Reserved Circle control frame".into());
        }
        if publishing.group {
            circle::check_send(&state, &publish_binding, &final_upload.conversation_id)?;
        }
        let mut client = state.client.lock().map_err(|e| e.to_string())?;
        require_confirmed_live_action_binding_current(&state, &publish_binding)?;
        if client.authenticated_user_id()? != user
            || !state
                .attachment_session
                .lock()
                .map_err(|e| e.to_string())?
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &scope))
        {
            return Err("attachment session changed".into());
        }
        final_upload.validate(&state, &client)?;
        if !active.begin_commit() {
            return Err("transfer stopped".into());
        }
        // Persist the point of no return under the same client lock used by
        // quarantine writers. No restart can issue a second message here.
        queue(&client, &origin, &user)?.update(&id, &encode(&publishing)?, Some(&[]))?;
        state.runtime.block_on(client.send_message_with_attachments(
            &final_upload.conversation_id,
            &final_upload.text,
            final_upload.reply_to_id.as_deref(),
            outgoing,
        ))
    })
    .await;
    if *transfer.active.phase.lock().map_err(|e| e.to_string())? == Phase::Committing {
        summary.status = Status::Publishing;
        if sequence.is_err() {
            return Err("Delivery unconfirmed. Check the chat before sending again.".into());
        }
    }
    Ok(Completed {
        sequence: Some(sequence?),
        mime: None,
        conversation_id: Some(conversation_id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_store::db::VeilDb;

    #[test]
    fn encrypted_queue_reopens_in_scope_and_never_resurrects_cancelled_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private.db");
        let key = [42; 32];
        let origin = "https://test.example:443";
        let job = Job::Download {
            message_id: "m1".into(),
            ordinal: 0,
            destination: dir.path().join("PrivateDestination.bin"),
            media_id: "a".repeat(32),
            file_name: "Visible.bin".into(),
        };
        let mut summary = job.summary().unwrap();
        let id = summary.id.clone();
        {
            let db = VeilDb::open(&path, &key).unwrap();
            let q = db.attachment_queue(origin, "alice");
            q.insert(&id, &encode(&summary).unwrap(), &encode(&job).unwrap())
                .unwrap();
            summary.percent = 47;
            summary.status = Status::Paused;
            q.update(&id, &encode(&summary).unwrap(), None).unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        for marker in [b"PrivateDestination".as_slice(), b"Visible.bin".as_slice()] {
            assert!(!bytes.windows(marker.len()).any(|window| window == marker));
        }
        let db = VeilDb::open(&path, &key).unwrap();
        for other in [
            db.attachment_queue(origin, "bob"),
            db.attachment_queue("https://other.example:443", "alice"),
        ] {
            assert!(other.list().unwrap().is_empty());
            assert!(other.load(&id).is_err());
            other.remove(&id).unwrap();
        }
        let q = db.attachment_queue(origin, "alice");
        let (header, payload) = q.load(&id).unwrap();
        let restored: Summary = decode(&header).unwrap();
        assert!(restored.status == Status::Paused);
        assert_eq!(restored.percent, 47);
        assert!(!String::from_utf8(header)
            .unwrap()
            .contains("PrivateDestination"));
        let Job::Download { destination, .. } = decode(&payload).unwrap() else {
            panic!()
        };
        assert_eq!(destination, dir.path().join("PrivateDestination.bin"));
        q.remove(&id).unwrap();
        assert!(q.update(&id, b"late", None).is_err());
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn pause_and_cancel_win_before_commit_and_cache_names_are_native_only() {
        for phase in [Phase::Paused, Phase::Cancelled] {
            let run = Active::default();
            *run.phase.lock().unwrap() = phase;
            assert!(run.stopped());
            assert!(!run.begin_commit());
        }
        let run = Active::default();
        assert!(run.begin_commit());
        assert!(!run.begin_commit());
        for invalid in [
            "../relative",
            "C:\\outside",
            &"F".repeat(32),
            &"x".repeat(32),
        ] {
            assert!(validate_id(invalid).is_err());
        }
    }

    #[tokio::test]
    async fn upload_checkpoint_preserves_key_and_plan_only_in_native_payload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sensitive.bin");
        std::fs::write(&path, b"original").unwrap();
        let mut source = Source::inspect(path.clone()).unwrap();
        let key = [99; 32];
        let plan = veil_uploads::prepare_streaming_upload(&key, &path)
            .await
            .unwrap();
        source.checkpoint = Some(Checkpoint {
            file_id: "b".repeat(32),
            key,
            plan,
        });
        let restored: Source = decode(&encode(&source).unwrap()).unwrap();
        restored.check().unwrap();
        let saved = restored.checkpoint.as_ref().unwrap();
        assert_eq!(saved.file_id, "b".repeat(32));
        saved.plan.validate(&saved.key).unwrap();
        std::fs::write(&path, b"changed source").unwrap();
        assert!(restored.check().is_err());
    }
}
