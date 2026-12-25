//! Local Windows controls. The OS prompt can unlock an enrolled vault, never
//! authorize a device revocation, change a PIN or reveal recovery words.
use super::*;

static LOCK_STAMP: AtomicU64 = AtomicU64::new(0);
static REGISTERED: AtomicBool = AtomicBool::new(false);
static PROTECTED: AtomicBool = AtomicBool::new(false);
pub(super) fn lock_stamp() -> u64 {
    LOCK_STAMP.load(Ordering::Acquire)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
    use windows::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        System::{DataExchange::*, RemoteDesktop::*, WinRT::IUserConsentVerifierInterop},
        UI::Shell::{DefSubclassProc, SetWindowSubclass},
    };
    static HANDLE: std::sync::OnceLock<AppHandle> = std::sync::OnceLock::new();
    unsafe extern "system" fn session(
        hwnd: HWND,
        msg: u32,
        w: WPARAM,
        l: LPARAM,
        _id: usize,
        _data: usize,
    ) -> LRESULT {
        // WM_WTSSESSION_CHANGE: console disconnect, remote disconnect, logoff, lock.
        if msg == 0x02b1 && matches!(w.0, 2 | 4 | 6 | 7) {
            LOCK_STAMP.fetch_add(1, Ordering::AcqRel);
            let _ = std::panic::catch_unwind(|| {
                if let Some(app) = HANDLE.get() {
                    let state = app.state::<AppState>();
                    if let Ok(_transition) = state.session_transition.lock() {
                        if configured_pin(&state) && state.unlocked.load(Ordering::Acquire) {
                            let _ = reset_sensitive_state_locked(&state);
                            state.lock_event_pending.store(false, Ordering::Release);
                            let _ = app.emit("veil://locked", serde_json::json!({}));
                        }
                    };
                }
            });
        } else if msg == 0x0082 {
            // SAFETY: WM_NCDESTROY is the final notification for this HWND.
            unsafe {
                let _ = WTSUnRegisterSessionNotification(hwnd);
            }
            REGISTERED.store(false, Ordering::Release);
        }
        // SAFETY: pass unmodified subclass arguments to the next procedure.
        unsafe { DefSubclassProc(hwnd, msg, w, l) }
    }
    pub(super) fn install(app: &AppHandle) {
        let Some(window) = app.get_webview_window("main") else {
            return;
        };
        let Ok(handle) = window.hwnd() else { return };
        if HANDLE.set(app.clone()).is_err() {
            return;
        }
        // SAFETY: setup runs on the UI thread, for the lifetime of the main HWND.
        unsafe {
            let hwnd = HWND(handle.0);
            if SetWindowSubclass(hwnd, Some(session), 1, 0).as_bool()
                && WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION).is_ok()
            {
                REGISTERED.store(true, Ordering::Release);
            }
        }
    }
    pub(super) async fn prompt(app: AppHandle) -> Result<bool, String> {
        let hwnd = app
            .get_webview_window("main")
            .ok_or("Window unavailable")?
            .hwnd()
            .map_err(|_| "Window unavailable")?
            .0 as usize;
        tauri::async_runtime::spawn_blocking(move || -> windows::core::Result<bool> {
            let interop: IUserConsentVerifierInterop =
                windows::core::factory::<UserConsentVerifier, _>()?;
            // SAFETY: the system owns the dialog. The HWND is only used as its parent.
            let request: windows_future::IAsyncOperation<UserConsentVerificationResult> = unsafe {
                interop.RequestVerificationForWindowAsync(
                    HWND(hwnd as *mut _),
                    &windows::core::HSTRING::from("Verify your identity for Veil"),
                )
            }?;
            Ok(request.join()? == UserConsentVerificationResult::Verified)
        })
        .await
        .map_err(|_| "Windows verification failed")?
        .map_err(|_| "Windows Hello unavailable".into())
    }
    pub(super) fn expire(app: &AppHandle, text: &str) {
        // Do not keep plaintext in a timer. Recheck the system sequence under
        // the clipboard lock so that a later copy can never be cleared.
        let seq = unsafe { GetClipboardSequenceNumber() };
        if seq == 0 || !app.clipboard().read_text().is_ok_and(|v| v == text) {
            return;
        }
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            // SAFETY: the same thread closes each successful OpenClipboard.
            unsafe {
                if OpenClipboard(None).is_ok() {
                    if GetClipboardSequenceNumber() == seq {
                        let _ = EmptyClipboard();
                    }
                    let _ = CloseClipboard();
                }
            }
        });
    }
}

pub(super) fn install(_app: &AppHandle) {
    #[cfg(windows)]
    platform::install(_app);
}
fn hello_entry() -> String {
    format!("{}-hello-v1", PIN_MATERIAL_ACCOUNT)
}
fn enrolled() -> bool {
    if !cfg!(windows) || !REGISTERED.load(Ordering::Acquire) {
        return false;
    }
    let Ok((mut hash, mut salt)) = load_pin_material() else {
        return false;
    };
    hash.zeroize();
    let matches = keychain::get_optional_seed(&hello_entry())
        .ok()
        .flatten()
        .is_some_and(|v| !salt.is_empty() && v == salt);
    salt.zeroize();
    matches
}
#[tauri::command]
pub(super) fn desktop_guard_status() -> serde_json::Value {
    serde_json::json!({"windows":cfg!(windows),"linked":REGISTERED.load(Ordering::Acquire),"capture":PROTECTED.load(Ordering::Acquire),"hello":enrolled()})
}
#[tauri::command]
pub(super) fn set_capture_shield(
    state: State<'_, AppState>,
    window: tauri::WebviewWindow,
    enabled: bool,
) -> Result<(), String> {
    require_unlocked(&state)?;
    if !cfg!(windows) || window.label() != "main" {
        return Err("Screen protection unavailable".into());
    }
    window
        .set_content_protected(enabled)
        .map_err(|_| "Screen protection unavailable")?;
    PROTECTED.store(enabled, Ordering::Release);
    Ok(())
}

#[cfg(not(windows))]
mod platform {
    use super::*;
    pub(super) async fn prompt(_: AppHandle) -> Result<bool, String> {
        Err("Windows Hello unavailable".into())
    }
}

#[tauri::command]
pub(super) async fn set_hello(
    app: AppHandle,
    state: State<'_, AppState>,
    pin: String,
    enabled: bool,
) -> Result<(), String> {
    let epoch = state.session_epoch.load(Ordering::Acquire);
    let stamp = lock_stamp();
    require_unlocked(&state)?;
    if !REGISTERED.load(Ordering::Acquire)
        || !configured_pin(&state)
        || !verify_pin_throttled(&state, pin).await?
    {
        return Err("Device PIN required".into());
    }
    if enabled && !platform::prompt(app).await? {
        return Err("Windows Hello was not confirmed".into());
    }
    let _transition = state.session_transition.lock().map_err(|e| e.to_string())?;
    require_session_still_unlocked(&state)?;
    if epoch != state.session_epoch.load(Ordering::Acquire) || stamp != lock_stamp() {
        return Err("Session changed".into());
    }
    if enabled {
        let (mut hash, mut salt) = load_pin_material()?;
        hash.zeroize();
        let result = keychain::store_seed(&hello_entry(), &salt);
        salt.zeroize();
        result
    } else {
        keychain::delete_seed(&hello_entry())
    }
}
#[tauri::command]
pub(super) async fn unlock_hello(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let stamp = lock_stamp();
    let epoch = state.session_epoch.load(Ordering::Acquire);
    if state.unlocked.load(Ordering::Acquire) || !configured_pin(&state) || !enrolled() {
        return Ok(false);
    }
    if !platform::prompt(app).await?
        || epoch != state.session_epoch.load(Ordering::Acquire)
        || !enrolled()
    {
        return Ok(false);
    }
    finish_unlock(state, true, stamp)
}
#[tauri::command]
pub(super) fn copy_ephemeral(
    state: State<'_, AppState>,
    app: AppHandle,
    text: String,
) -> Result<(), String> {
    let text = Zeroizing::new(text);
    require_unlocked(&state)?;
    if text.len() > 256 * 1024 || text.is_empty() {
        return Err("Invalid selection".into());
    }
    app.clipboard()
        .write_text(text.to_string())
        .map_err(|_| "Could not copy selection")?;
    #[cfg(windows)]
    platform::expire(&app, text.as_str());
    Ok(())
}
