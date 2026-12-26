use std::sync::atomic::Ordering;
use std::sync::Arc;

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use tauri::{AppHandle, CloseRequestApi, Emitter, Manager, WebviewWindow};
use tracing::{error, warn};
use winlock_ipc::IpcRequest;
use winlock_windows::{exclude_window_from_capture, get_window_display_affinity};

use crate::ipc_client::AppState;

pub const LOCK_OVERLAY_LABEL: &str = "lock-overlay";
const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

/// Extracts the Win32 `HWND` as `isize` from a Tauri `WebviewWindow`.
pub fn extract_hwnd(window: &WebviewWindow) -> Result<isize, String> {
    let handle = window
        .window_handle()
        .map_err(|e| format!("Failed to access window handle: {e}"))?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Ok(win32.hwnd.get()),
        other => Err(format!("Expected Win32 window handle, got {other:?}")),
    }
}

/// Applies `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` to `window` and verifies the affinity.
pub fn apply_capture_exclusion(window: &WebviewWindow, state: &AppState) -> Result<u32, String> {
    let hwnd = extract_hwnd(window)?;
    exclude_window_from_capture(hwnd)
        .map_err(|e| format!("exclude_window_from_capture failed: {e}"))?;
    let affinity = get_window_display_affinity(hwnd)
        .map_err(|e| format!("get_window_display_affinity failed: {e}"))?;
    state
        .overlay_affinity_excluded
        .store(affinity == WDA_EXCLUDEFROMCAPTURE, Ordering::SeqCst);
    Ok(affinity)
}

/// Shows, focuses, and enforces `WDA_EXCLUDEFROMCAPTURE` on the `lock-overlay` window.
pub fn show_lock_overlay(app: &AppHandle) {
    let Some(win) = app.get_webview_window(LOCK_OVERLAY_LABEL) else {
        error!("lock-overlay window is missing");
        return;
    };

    let state = app.state::<Arc<AppState>>();
    if let Err(err) = apply_capture_exclusion(&win, &state) {
        warn!(error = %err, "Failed to apply WDA_EXCLUDEFROMCAPTURE prior to showing overlay");
    }

    let _ = win.unminimize();
    let _ = win.center();
    let _ = win.set_always_on_top(true);
    let _ = win.show();
    let _ = win.set_focus();

    // Re-verify affinity once the window is visible and DWM has attached its surface.
    if let Err(err) = apply_capture_exclusion(&win, &state) {
        warn!(error = %err, "Failed to verify WDA_EXCLUDEFROMCAPTURE after showing overlay");
    }
}

/// Hides the `lock-overlay` window without destroying it.
pub fn hide_lock_overlay(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(LOCK_OVERLAY_LABEL) {
        let _ = win.hide();
    }
}

/// Intercepts `CloseRequested` on `lock-overlay`: prevents closing, pops ONLY the active front
/// challenge from the FIFO queue, keeps the overlay visible if more challenges remain queued,
/// and sends `IpcRequest::CancelUnlock` so the service terminates the suspended process cleanly.
pub fn handle_overlay_close_requested(app: &AppHandle, api: &CloseRequestApi) {
    api.prevent_close();

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app_handle.state::<Arc<AppState>>();
        let (popped, next_front) = state.pop_front_lock_prompt().await;
        let queue_len = state.pending_lock_prompts.read().await.len();
        let _ = app_handle.emit("winlock://lock-queue-changed", queue_len);

        if let Some(next) = next_front {
            show_lock_overlay(&app_handle);
            let _ = app_handle.emit("winlock://lock-prompt", &next);
        } else {
            hide_lock_overlay(&app_handle);
        }

        if let Some(prompt) = popped {
            if let Err(err) = state
                .send_request(IpcRequest::CancelUnlock {
                    challenge_id: prompt.challenge_id,
                })
                .await
            {
                warn!(error = %err, "Failed to send CancelUnlock on lock-overlay dismiss");
            }
        }
    });
}
