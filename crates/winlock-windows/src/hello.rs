//! Windows Hello (`UserConsentVerifier` / `IUserConsentVerifierInterop`) verification.

use std::ffi::c_void;

use serde::{Deserialize, Serialize};
use windows::core::{factory, HSTRING};
use windows::Foundation::IAsyncOperation;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::{HWND, RPC_E_CHANGED_MODE};
use windows::Win32::System::WinRT::{
    IUserConsentVerifierInterop, RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED,
};

/// Availability state of Windows Hello on the current device/user account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelloAvailability {
    Available,
    DeviceNotPresent,
    NotConfiguredForUser,
    DisabledByPolicy,
    Unknown(String),
}

impl HelloAvailability {
    #[must_use]
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }
}

/// Result of a Windows Hello verification prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelloVerifyOutcome {
    Verified,
    Canceled,
    NotAvailable(String),
    Failed(String),
}

struct RoMtaGuard {
    should_uninit: bool,
}

impl RoMtaGuard {
    fn init_mta() -> Result<Self, windows::core::Error> {
        match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
            Ok(()) => Ok(Self {
                should_uninit: true,
            }),
            Err(err) if err.code() == RPC_E_CHANGED_MODE => Ok(Self {
                should_uninit: false,
            }),
            Err(err) => Err(err),
        }
    }
}

impl Drop for RoMtaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                RoUninitialize();
            }
        }
    }
}

fn check_hello_availability_on_mta() -> HelloAvailability {
    let _ro = match RoMtaGuard::init_mta() {
        Ok(guard) => guard,
        Err(err) => return HelloAvailability::Unknown(format!("RoInitialize failed: {err}")),
    };

    let op = match UserConsentVerifier::CheckAvailabilityAsync() {
        Ok(op) => op,
        Err(err) => {
            return HelloAvailability::Unknown(format!("CheckAvailabilityAsync failed: {err}"))
        }
    };

    match op.get() {
        Ok(UserConsentVerifierAvailability::Available) => HelloAvailability::Available,
        Ok(UserConsentVerifierAvailability::DeviceNotPresent) => {
            HelloAvailability::DeviceNotPresent
        }
        Ok(UserConsentVerifierAvailability::NotConfiguredForUser) => {
            HelloAvailability::NotConfiguredForUser
        }
        Ok(UserConsentVerifierAvailability::DisabledByPolicy) => {
            HelloAvailability::DisabledByPolicy
        }
        Ok(UserConsentVerifierAvailability::DeviceBusy) => {
            HelloAvailability::Unknown("device_busy".into())
        }
        Ok(other) => HelloAvailability::Unknown(format!("{other:?}")),
        Err(err) => HelloAvailability::Unknown(format!("CheckAvailabilityAsync.get failed: {err}")),
    }
}

/// Checks Windows Hello availability on a dedicated MTA thread so STA UI threads never deadlock.
#[must_use]
pub fn check_hello_availability() -> HelloAvailability {
    let handle = std::thread::Builder::new()
        .name("winlock-hello-avail".into())
        .spawn(check_hello_availability_on_mta);

    match handle {
        Ok(join) => join.join().unwrap_or_else(|_| {
            HelloAvailability::Unknown("hello availability thread panicked".into())
        }),
        Err(err) => HelloAvailability::Unknown(format!("failed to spawn hello thread: {err}")),
    }
}

/// Synchronous HWND-bound Windows Hello prompt executed on a dedicated WinRT MTA thread.
#[must_use]
pub fn request_hello_verification_for_window_blocking(
    hwnd: isize,
    prompt_message: &str,
) -> HelloVerifyOutcome {
    let message = prompt_message.to_owned();
    let handle = std::thread::Builder::new()
        .name("winlock-hello-verify".into())
        .spawn(move || request_hello_on_mta(hwnd, &message));

    match handle {
        Ok(join) => join.join().unwrap_or_else(|_| {
            HelloVerifyOutcome::Failed("hello verification thread panicked".into())
        }),
        Err(err) => HelloVerifyOutcome::Failed(format!("failed to spawn hello thread: {err}")),
    }
}

/// Async HWND-bound Windows Hello prompt that executes on a dedicated MTA thread
/// (`RoInitialize(RO_INIT_MULTITHREADED)`) so `.get()` never deadlocks the UI STA thread.
pub async fn request_hello_verification_for_window(
    hwnd: isize,
    prompt_message: &str,
) -> HelloVerifyOutcome {
    let message = prompt_message.to_owned();
    let (tx, rx) = tokio::sync::oneshot::channel();

    match std::thread::Builder::new()
        .name("winlock-hello-verify".into())
        .spawn(move || {
            let outcome = request_hello_on_mta(hwnd, &message);
            let _ = tx.send(outcome);
        }) {
        Ok(_) => match rx.await {
            Ok(outcome) => outcome,
            Err(_) => HelloVerifyOutcome::Failed("hello verification channel closed".into()),
        },
        Err(err) => HelloVerifyOutcome::Failed(format!("failed to spawn hello thread: {err}")),
    }
}

fn request_hello_on_mta(hwnd: isize, prompt_message: &str) -> HelloVerifyOutcome {
    let _ro = match RoMtaGuard::init_mta() {
        Ok(guard) => guard,
        Err(err) => return HelloVerifyOutcome::Failed(format!("RoInitialize failed: {err}")),
    };

    let h_msg = HSTRING::from(prompt_message);
    let async_op: IAsyncOperation<UserConsentVerificationResult> = if hwnd != 0 {
        let interop: IUserConsentVerifierInterop =
            match factory::<UserConsentVerifier, IUserConsentVerifierInterop>() {
                Ok(f) => f,
                Err(err) => {
                    return HelloVerifyOutcome::NotAvailable(format!(
                        "IUserConsentVerifierInterop factory unavailable: {err}"
                    ));
                }
            };

        match unsafe {
            interop.RequestVerificationForWindowAsync(HWND(hwnd as *mut c_void), &h_msg)
        } {
            Ok(op) => op,
            Err(err) => {
                return HelloVerifyOutcome::Failed(format!(
                    "RequestVerificationForWindowAsync failed: {err}"
                ));
            }
        }
    } else {
        match UserConsentVerifier::RequestVerificationAsync(&h_msg) {
            Ok(op) => op,
            Err(err) => {
                return HelloVerifyOutcome::Failed(format!(
                    "RequestVerificationAsync failed: {err}"
                ));
            }
        }
    };

    match async_op.get() {
        Ok(UserConsentVerificationResult::Verified) => HelloVerifyOutcome::Verified,
        Ok(UserConsentVerificationResult::Canceled) => HelloVerifyOutcome::Canceled,
        Ok(UserConsentVerificationResult::DeviceNotPresent) => {
            HelloVerifyOutcome::NotAvailable("device_not_present".into())
        }
        Ok(UserConsentVerificationResult::NotConfiguredForUser) => {
            HelloVerifyOutcome::NotAvailable("not_configured_for_user".into())
        }
        Ok(UserConsentVerificationResult::DisabledByPolicy) => {
            HelloVerifyOutcome::NotAvailable("disabled_by_policy".into())
        }
        Ok(UserConsentVerificationResult::DeviceBusy) => {
            HelloVerifyOutcome::NotAvailable("device_busy".into())
        }
        Ok(UserConsentVerificationResult::RetriesExhausted) => {
            HelloVerifyOutcome::Failed("retries_exhausted".into())
        }
        Ok(other) => HelloVerifyOutcome::Failed(format!("unexpected Hello result: {other:?}")),
        Err(err) => HelloVerifyOutcome::Failed(format!("Hello async operation failed: {err}")),
    }
}
