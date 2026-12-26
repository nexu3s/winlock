//! Process DACL hardening and window screen-capture exclusion (`WDA_EXCLUDEFROMCAPTURE`).

use std::ffi::c_void;
use std::ptr;

use windows::core::{HRESULT, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL, HWND};
use windows::Win32::Security::Authorization::{
    SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, SET_ACCESS, SE_KERNEL_OBJECT,
    TRUSTEE_IS_GROUP, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    CreateWellKnownSid, WinAuthenticatedUserSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
    WELL_KNOWN_SID_TYPE,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, PROCESS_ALL_ACCESS, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowDisplayAffinity, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
};

const PROCESS_SYNCHRONIZE_RIGHT: u32 = 0x0010_0000;

use crate::error::{WinError, WinResult};

struct AclLocalFreeGuard(*mut ACL);

impl Drop for AclLocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0.cast::<c_void>()));
            }
        }
    }
}

fn create_well_known_sid_aligned(sid_type: WELL_KNOWN_SID_TYPE) -> WinResult<Vec<u64>> {
    let mut size: u32 = 128;
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    unsafe {
        CreateWellKnownSid(
            sid_type,
            None,
            PSID(buf.as_mut_ptr().cast::<c_void>()),
            &mut size,
        )?;
    }
    buf.truncate((size as usize).div_ceil(8));
    Ok(buf)
}

/// Hardens the current process DACL so standard non-admin users cannot terminate,
/// suspend, or inject memory into the process (`PROCESS_TERMINATE`, `PROCESS_VM_WRITE`,
/// `PROCESS_VM_OPERATION`, `PROCESS_SUSPEND_RESUME`), while preserving full access
/// for `SYSTEM` and `Administrators`.
pub fn harden_current_process_dacl() -> WinResult<()> {
    let mut system_sid = create_well_known_sid_aligned(WinLocalSystemSid)?;
    let mut admins_sid = create_well_known_sid_aligned(WinBuiltinAdministratorsSid)?;
    let mut auth_users_sid = create_well_known_sid_aligned(WinAuthenticatedUserSid)?;

    let entries = [
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: PROCESS_ALL_ACCESS.0,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: PWSTR(system_sid.as_mut_ptr().cast::<u16>()),
            },
        },
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: PROCESS_ALL_ACCESS.0,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_GROUP,
                ptstrName: PWSTR(admins_sid.as_mut_ptr().cast::<u16>()),
            },
        },
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: PROCESS_QUERY_LIMITED_INFORMATION.0 | PROCESS_SYNCHRONIZE_RIGHT,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: PWSTR(auth_users_sid.as_mut_ptr().cast::<u16>()),
            },
        },
    ];

    let mut new_dacl: *mut ACL = ptr::null_mut();
    let err = unsafe { SetEntriesInAclW(Some(&entries), None, &mut new_dacl) };
    if err != ERROR_SUCCESS {
        return Err(WinError::Win32(windows::core::Error::from(
            HRESULT::from_win32(err.0),
        )));
    }
    let _dacl_guard = AclLocalFreeGuard(new_dacl);

    let set_err = unsafe {
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl.cast_const()),
            None,
        )
    };
    if set_err != ERROR_SUCCESS {
        let win_err = windows::core::Error::from(HRESULT::from_win32(set_err.0));
        if set_err.0 == 5 {
            return Err(WinError::AccessDenied);
        }
        return Err(WinError::Win32(win_err));
    }

    Ok(())
}

/// Excludes a window (`HWND`) owned by the current process from screen capture
/// (`SetWindowDisplayAffinity(..., WDA_EXCLUDEFROMCAPTURE)` = `0x00000011`).
pub fn exclude_window_from_capture(hwnd: isize) -> WinResult<()> {
    if hwnd == 0 {
        return Err(WinError::InvalidArgument("null HWND".into()));
    }
    let handle = HWND(hwnd as *mut c_void);
    unsafe {
        SetWindowDisplayAffinity(handle, WDA_EXCLUDEFROMCAPTURE)?;
    }
    Ok(())
}

/// Queries the current `WINDOW_DISPLAY_AFFINITY` value for `hwnd`.
pub fn get_window_display_affinity(hwnd: isize) -> WinResult<u32> {
    if hwnd == 0 {
        return Err(WinError::InvalidArgument("null HWND".into()));
    }
    let handle = HWND(hwnd as *mut c_void);
    let mut affinity: u32 = 0;
    unsafe {
        GetWindowDisplayAffinity(handle, &mut affinity)?;
    }
    Ok(affinity)
}
