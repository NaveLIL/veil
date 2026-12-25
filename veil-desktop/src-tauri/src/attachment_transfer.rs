use super::{
    authenticated_rest_binding, require_confirmed_live_action_binding_current, AppState,
    RestBinding, RestOrigin, VeilClient,
};
use std::sync::{atomic::Ordering, Arc};
use veil_uploads::{TransferControl, TransferProgress, TransferStage};

/// Shared only across confirmed reconnects of the same unlocked account.
/// Switching away and back must not resurrect an in-flight operation.
#[derive(PartialEq, Eq)]
pub(super) struct AttachmentSession {
    pub(super) origin: RestOrigin,
    pub(super) user_id: String,
    epoch: u64,
}

impl AttachmentSession {
    pub(super) fn select_origin(state: &AppState, origin: &RestOrigin) -> Result<(), String> {
        let mut current = state.attachment_session.lock().map_err(|e| e.to_string())?;
        if current.as_ref().is_some_and(|s| s.origin != *origin) {
            *current = None;
        }
        Ok(())
    }

    pub(super) fn confirm(
        state: &AppState,
        origin: &RestOrigin,
        user_id: String,
    ) -> Result<(), String> {
        let next = Self {
            origin: origin.clone(),
            user_id,
            epoch: state.session_epoch.load(Ordering::Acquire),
        };
        let mut current = state.attachment_session.lock().map_err(|e| e.to_string())?;
        if current.as_deref() != Some(&next) {
            *current = Some(Arc::new(next));
        }
        Ok(())
    }
}

pub(super) type ProgressChannel = tauri::ipc::Channel<serde_json::Value>;

pub(super) struct AttachmentTransfer<'a> {
    state: &'a AppState,
    pub(super) scope: Arc<AttachmentSession>,
    pub(super) active: Arc<super::attachment_queue::Active>,
    updates: ProgressChannel,
    last_stage: Option<TransferStage>,
    percent: u64,
}

impl<'a> AttachmentTransfer<'a> {
    pub(super) fn start(
        state: &'a AppState,
        binding: &RestBinding,
        user_id: &str,
        updates: ProgressChannel,
    ) -> Result<Self, String> {
        let scope = state
            .attachment_session
            .lock()
            .map_err(|e| e.to_string())?
            .clone()
            .ok_or("attachment session unavailable")?;
        let transfer = Self {
            state,
            scope,
            active: Default::default(),
            updates,
            last_stage: None,
            percent: 0,
        };
        if transfer.scope.user_id != user_id || transfer.binding().as_ref() != Some(binding) {
            return Err("attachment session changed".into());
        }
        Ok(transfer)
    }

    fn binding(&self) -> Option<RestBinding> {
        let binding = authenticated_rest_binding(self.state).ok()?;
        require_confirmed_live_action_binding_current(self.state, &binding).ok()?;
        (self.scope.origin == binding.origin && !self.is_cancelled()).then_some(binding)
    }

    pub(super) async fn ready(&mut self) -> Result<RestBinding, String> {
        veil_uploads::streaming::wait_for_transfer_ready(self)
            .await
            .map_err(|e| e.to_string())?;
        self.binding()
            .ok_or_else(|| "attachment session changed".into())
    }

    pub(super) fn notify(&self, event: serde_json::Value) {
        let _ = self.updates.send(event);
    }

    pub(super) fn same_session(&self) -> bool {
        self.state.unlocked.load(Ordering::Acquire)
            && self.scope.epoch == self.state.session_epoch.load(Ordering::Acquire)
            && self.state.attachment_session.lock().is_ok_and(|session| {
                session
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, &self.scope))
            })
    }
}

impl TransferControl for AttachmentTransfer<'_> {
    fn is_cancelled(&self) -> bool {
        !self.same_session() || self.active.stopped()
    }

    fn begin_commit(&mut self) -> bool {
        self.same_session() && self.active.begin_commit()
    }

    fn is_ready(&self) -> bool {
        self.binding().is_some()
    }

    fn on_progress(&mut self, progress: TransferProgress) {
        let (done, total) = match progress.stage {
            TransferStage::Preparing | TransferStage::Verifying => {
                (progress.plaintext_bytes, progress.total_plaintext_bytes)
            }
            _ => (progress.ciphertext_bytes, progress.total_ciphertext_bytes),
        };
        let percent = (done * 100).checked_div(total).unwrap_or(100);
        if matches!(
            progress.stage,
            TransferStage::Uploading | TransferStage::Downloading
        ) {
            self.active.percent.store(percent, Ordering::Release);
        }
        if self.last_stage == Some(progress.stage) && self.percent == percent {
            return;
        }
        self.percent = percent;
        self.last_stage = Some(progress.stage);
        let stage = match progress.stage {
            TransferStage::Preparing => "Preparing",
            TransferStage::Verifying => "Verifying",
            TransferStage::Uploading => "Uploading",
            TransferStage::Downloading => "Downloading",
        };
        let _ = self
            .updates
            .send(serde_json::json!({ "stage": stage, "percent": percent }));
    }

    fn on_retry(&mut self, attempt: usize) {
        // Restore the active label even for files where a chunk is < 1%.
        self.last_stage = None;
        let _ = self.updates.send(serde_json::json!({
            "stage": "Reconnecting", "attempt": attempt, "percent": self.percent
        }));
    }
}

// Only a Direct with the same persisted peer may be published after a rebind.
// Group membership and sender keys require a new explicit send.
pub(super) fn direct_peer(
    client: &VeilClient,
    conversation_id: &str,
) -> Result<Option<(String, Vec<u8>)>, String> {
    let rows = client
        .db()
        .ok_or("database not initialized")?
        .get_conversations()?;
    let row = rows
        .into_iter()
        .find(|row| row.id == conversation_id)
        .ok_or("attachment conversation is missing")?;
    Ok(match row.conv_type {
        veil_store::models::ConversationType::DM => Some(
            row.peer_user_id
                .zip(row.peer_identity_key)
                .ok_or("attachment recipient is unverified")?,
        ),
        _ => None,
    })
}
