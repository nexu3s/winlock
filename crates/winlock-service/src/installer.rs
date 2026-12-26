//! Windows Service Control Manager (SCM) installation, uninstallation,
//! failure recovery configuration, and service DACL hardening.

use std::ffi::{c_void, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use windows::core::{HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
use windows::Win32::Security::Authorization::{
    SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, SET_ACCESS, SE_FILE_OBJECT,
    SE_SERVICE, TRUSTEE_IS_GROUP, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    CreateWellKnownSid, WinAuthenticatedUserSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, WELL_KNOWN_SID_TYPE,
};
use windows::Win32::System::Services::{
    SERVICE_ALL_ACCESS, SERVICE_ENUMERATE_DEPENDENTS, SERVICE_INTERROGATE, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS,
};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// Internal Windows service name registered with SCM.
pub const SERVICE_NAME: &str = "WinLockService";
/// Display name shown in `services.msc`.
pub const SERVICE_DISPLAY_NAME: &str = "WinLock Guard Service";
/// Service description configured on installation.
pub const SERVICE_DESCRIPTION: &str =
    "WinLock application guard and encrypted vault protection service.";

const STANDARD_READ_CONTROL: u32 = 0x0002_0000;
const FILE_ALL_ACCESS_MASK: u32 = 0x001F_01FF;
const NON_ADMIN_SERVICE_ACCESS: u32 = SERVICE_QUERY_CONFIG
    | SERVICE_QUERY_STATUS
    | SERVICE_ENUMERATE_DEPENDENTS
    | SERVICE_INTERROGATE
    | STANDARD_READ_CONTROL;

/// Error returned by service installation or uninstallation operations.
#[derive(Debug)]
pub enum InstallerError {
    ServiceManager(windows_service::Error),
    Io(std::io::Error),
    Win32(windows::core::Error),
    InvalidArgument(String),
}

impl fmt::Display for InstallerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServiceManager(err) => write!(f, "SCM error: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Win32(err) => write!(f, "Win32 security error: {err}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for InstallerError {}

impl From<windows_service::Error> for InstallerError {
    fn from(err: windows_service::Error) -> Self {
        Self::ServiceManager(err)
    }
}

impl From<std::io::Error> for InstallerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<windows::core::Error> for InstallerError {
    fn from(err: windows::core::Error) -> Self {
        Self::Win32(err)
    }
}

struct AclLocalFreeGuard(*mut ACL);

impl Drop for AclLocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SetEntriesInAclW` via `LocalAlloc`.
            unsafe {
                let _ = LocalFree(HLOCAL(self.0.cast::<c_void>()));
            }
        }
    }
}

/// Build the [`ServiceInfo`] descriptor used to register `WinLockService`.
#[must_use]
pub fn build_service_info(executable_path: PathBuf) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path,
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    }
}

/// Build the SCM crash recovery actions (1s, 5s, 10s restart).
#[must_use]
pub fn build_failure_actions() -> ServiceFailureActions {
    ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(1),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
        ]),
    }
}

fn stop_service_and_wait(service: &windows_service::service::Service) {
    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
            for _ in 0..24 {
                std::thread::sleep(Duration::from_millis(250));
                if let Ok(s) = service.query_status() {
                    if s.current_state == ServiceState::Stopped {
                        break;
                    }
                }
            }
        }
    }
}

/// Stop `WinLockService` cleanly if it is currently installed and running (used before upgrades).
pub fn stop_service_if_running() -> Result<(), InstallerError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    if let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    ) {
        stop_service_and_wait(&service);
        tracing::info!(service = SERVICE_NAME, "stopped Windows service");
    }
    Ok(())
}

/// Install or upgrade `WinLockService` (`LocalSystem`, `AutoStart`, `--service`), configure
/// 1s/5s/10s restart failure actions, harden the service DACL against non-admin
/// stop/delete/DACL modification, and start the service immediately.
pub fn install_service(bin_path: Option<&Path>) -> Result<(), InstallerError> {
    let executable_path = match bin_path {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()?,
    };
    if !executable_path.exists() {
        return Err(InstallerError::InvalidArgument(format!(
            "service executable does not exist: {}",
            executable_path.display()
        )));
    }

    let manager_access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let manager = ServiceManager::local_computer(None::<&str>, manager_access)?;

    let service_info = build_service_info(executable_path);
    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::ALL_ACCESS) {
        Ok(existing) => {
            stop_service_and_wait(&existing);
            existing.change_config(&service_info)?;
            existing
        }
        Err(_) => manager.create_service(&service_info, ServiceAccess::ALL_ACCESS)?,
    };

    service.set_description(SERVICE_DESCRIPTION)?;
    service.update_failure_actions(build_failure_actions())?;
    harden_service_dacl(SERVICE_NAME)?;

    // Start the service immediately so protection is active right after installation.
    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Running
            && status.current_state != ServiceState::StartPending
        {
            service.start(&[] as &[&std::ffi::OsStr])?;
        }
    } else {
        let _ = service.start(&[] as &[&std::ffi::OsStr]);
    }

    tracing::info!(
        service = SERVICE_NAME,
        "installed, hardened, and started Windows service"
    );
    Ok(())
}

/// Stop (if running) and uninstall `WinLockService` from SCM (idempotent if already removed).
pub fn uninstall_service() -> Result<(), InstallerError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
    ) else {
        tracing::info!(
            service = SERVICE_NAME,
            "Windows service not installed; nothing to uninstall"
        );
        return Ok(());
    };

    stop_service_and_wait(&service);
    service.delete()?;
    tracing::info!(service = SERVICE_NAME, "uninstalled Windows service");
    Ok(())
}

/// 8-byte-aligned buffer holding a Windows `SID` structure for `EXPLICIT_ACCESS_W`.
struct SidBuffer(Vec<u64>);

impl SidBuffer {
    fn new_well_known(sid_type: WELL_KNOWN_SID_TYPE) -> Result<Self, InstallerError> {
        let mut buf = vec![0u64; 16]; // 128 bytes (> SECURITY_MAX_SID_SIZE = 68)
        let mut size: u32 = 128;
        // SAFETY: `buf` is 128 bytes (8-byte aligned) and writable; `CreateWellKnownSid` initializes the SID.
        unsafe {
            CreateWellKnownSid(
                sid_type,
                None,
                PSID(buf.as_mut_ptr().cast::<c_void>()),
                &mut size,
            )?;
        }
        Ok(Self(buf))
    }

    fn as_trustee_pwstr(&mut self) -> PWSTR {
        PWSTR(self.0.as_mut_ptr().cast::<u16>())
    }
}

/// Apply a protected DACL to the named Windows service so `SYSTEM` and `Administrators`
/// retain full control while non-admin `Authenticated Users` only receive read/query rights
/// (blocking `SERVICE_STOP`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, and `SERVICE_CHANGE_CONFIG`).
pub fn harden_service_dacl(service_name: &str) -> Result<(), InstallerError> {
    let mut system_sid = SidBuffer::new_well_known(WinLocalSystemSid)?;
    let mut admins_sid = SidBuffer::new_well_known(WinBuiltinAdministratorsSid)?;
    let mut auth_users_sid = SidBuffer::new_well_known(WinAuthenticatedUserSid)?;

    let entries = [
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: SERVICE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: system_sid.as_trustee_pwstr(),
            },
        },
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: SERVICE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_GROUP,
                ptstrName: admins_sid.as_trustee_pwstr(),
            },
        },
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: NON_ADMIN_SERVICE_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: auth_users_sid.as_trustee_pwstr(),
            },
        },
    ];

    let mut new_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `entries` references valid SID buffers that outlive `SetEntriesInAclW`.
    let err = unsafe { SetEntriesInAclW(Some(&entries), None, &mut new_dacl) };
    if err != ERROR_SUCCESS {
        return Err(InstallerError::Win32(windows::core::Error::from(
            HRESULT::from_win32(err.0),
        )));
    }
    let _acl_guard = AclLocalFreeGuard(new_dacl);

    let wide_name: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `wide_name` is NUL-terminated UTF-16 and `new_dacl` is a valid ACL from `SetEntriesInAclW`.
    let set_err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide_name.as_ptr()),
            SE_SERVICE,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl.cast_const()),
            None,
        )
    };
    if set_err != ERROR_SUCCESS {
        return Err(InstallerError::Win32(windows::core::Error::from(
            HRESULT::from_win32(set_err.0),
        )));
    }

    Ok(())
}

/// Restrict the filesystem DACL on `path` (`%ProgramData%\WinLock` or `vault.db`) in `--service`
/// mode so ONLY `SYSTEM` and `Administrators` have `FILE_ALL_ACCESS`, stripping inherited
/// `Users` read access so unprivileged users cannot read `vault.db` or unwrap the DPAPI `MasterKey`.
pub fn restrict_service_data_dir_dacl(path: &Path) -> Result<(), InstallerError> {
    if !path.exists() {
        return Err(InstallerError::InvalidArgument(format!(
            "cannot restrict DACL on nonexistent path: {}",
            path.display()
        )));
    }

    let mut system_sid = SidBuffer::new_well_known(WinLocalSystemSid)?;
    let mut admins_sid = SidBuffer::new_well_known(WinBuiltinAdministratorsSid)?;

    let inheritance = if path.is_dir() {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };

    let entries = [
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS_MASK,
            grfAccessMode: SET_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: system_sid.as_trustee_pwstr(),
            },
        },
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS_MASK,
            grfAccessMode: SET_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_GROUP,
                ptstrName: admins_sid.as_trustee_pwstr(),
            },
        },
    ];

    let mut new_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `entries` references valid 8-byte-aligned SID buffers that outlive `SetEntriesInAclW`.
    let err = unsafe { SetEntriesInAclW(Some(&entries), None, &mut new_dacl) };
    if err != ERROR_SUCCESS {
        return Err(InstallerError::Win32(windows::core::Error::from(
            HRESULT::from_win32(err.0),
        )));
    }
    let _acl_guard = AclLocalFreeGuard(new_dacl);

    let wide_path: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `wide_path` is NUL-terminated UTF-16 and `new_dacl` is a valid ACL from `SetEntriesInAclW`.
    let set_err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide_path.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl.cast_const()),
            None,
        )
    };
    if set_err != ERROR_SUCCESS {
        return Err(InstallerError::Win32(windows::core::Error::from(
            HRESULT::from_win32(set_err.0),
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_info_and_failure_actions_match_spec() {
        let info = build_service_info(PathBuf::from(
            r"C:\Program Files\WinLock\winlock-service.exe",
        ));
        assert_eq!(info.name, OsString::from("WinLockService"));
        assert_eq!(info.service_type, ServiceType::OWN_PROCESS);
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
        assert_eq!(info.launch_arguments, vec![OsString::from("--service")]);
        assert!(info.account_name.is_none());

        let failure = build_failure_actions();
        let actions = failure.actions.expect("actions present");
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0].delay, Duration::from_secs(1));
        assert_eq!(actions[1].delay, Duration::from_secs(5));
        assert_eq!(actions[2].delay, Duration::from_secs(10));
        assert!(actions
            .iter()
            .all(|a| a.action_type == ServiceActionType::Restart));
    }

    #[test]
    fn non_admin_service_dacl_excludes_stop_delete_and_write_dac() {
        const SERVICE_STOP_BIT: u32 = 0x0020;
        const SERVICE_CHANGE_CONFIG_BIT: u32 = 0x0002;
        const DELETE_BIT: u32 = 0x0001_0000;
        const WRITE_DAC_BIT: u32 = 0x0004_0000;
        const WRITE_OWNER_BIT: u32 = 0x0008_0000;

        assert_eq!(NON_ADMIN_SERVICE_ACCESS & SERVICE_STOP_BIT, 0);
        assert_eq!(NON_ADMIN_SERVICE_ACCESS & SERVICE_CHANGE_CONFIG_BIT, 0);
        assert_eq!(NON_ADMIN_SERVICE_ACCESS & DELETE_BIT, 0);
        assert_eq!(NON_ADMIN_SERVICE_ACCESS & WRITE_DAC_BIT, 0);
        assert_eq!(NON_ADMIN_SERVICE_ACCESS & WRITE_OWNER_BIT, 0);
    }

    #[test]
    fn sid_buffer_is_aligned_and_data_dir_dacl_rejects_missing_path() {
        let mut sid = SidBuffer::new_well_known(WinLocalSystemSid).expect("SYSTEM SID");
        assert_eq!(
            sid.as_trustee_pwstr().0 as usize % std::mem::align_of::<u64>(),
            0
        );

        let missing = PathBuf::from(r"C:\nonexistent_winlock_data_dir_12345");
        assert!(matches!(
            restrict_service_data_dir_dacl(&missing),
            Err(InstallerError::InvalidArgument(_))
        ));
    }
}
