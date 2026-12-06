//! Strict native bootstrap preflight for clean Windows Installer ACLs.
//! Never trust an arbitrary broad DACL just because a path is in Program Files.
use super::*;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        EqualSid, GetLengthSid, IsValidSid, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    },
};
pub(super) fn trusted_baseline(file: &File) -> Result<(), IdentityDenied> {
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    let mut security = ptr::null_mut();
    struct Local(*mut c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    if unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut security,
        )
    } != 0
    {
        return Err(IdentityDenied);
    }
    let descriptor = Local(security);
    if descriptor.0.is_null() || owner.is_null() || acl.is_null() {
        return Err(IdentityDenied);
    }
    // Only an administrator/SYSTEM-owned package can be converted. Untrusted
    // trustees may read, never write, own, replace, rename or change its DACL.
    let mut system = [0x00000101u32, 0x05000000, 18];
    let mut admins = [0x00000201u32, 0x05000000, 32, 544];
    if unsafe { IsValidSid(owner) } == 0
        || (unsafe { EqualSid(owner, system.as_mut_ptr().cast()) } == 0
            && unsafe { EqualSid(owner, admins.as_mut_ptr().cast()) } == 0)
    {
        return Err(IdentityDenied);
    }
    let aces = unsafe { crate::windows_acl_snapshot::copy_installer_aces(descriptor.0, acl)? };
    let mut seen_system = false;
    let mut seen_admin = false;
    for ace in aces {
        if ace.len() < 20
            || ace[0] != 0
            || usize::from(u16::from_le_bytes([ace[2], ace[3]])) != ace.len()
            || ace[1] & !0x1f != 0
        {
            return Err(IdentityDenied);
        }
        let sid = ace[8..].to_vec();
        if unsafe { IsValidSid(sid.as_ptr().cast_mut().cast()) } == 0
            || unsafe { GetLengthSid(sid.as_ptr().cast_mut().cast()) } as usize != sid.len()
        {
            return Err(IdentityDenied);
        }
        let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
        if sid == [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0] {
            seen_system = true;
            if mask & !0x101f01ff != 0 {
                return Err(IdentityDenied);
            }
            continue;
        }
        if sid == [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0] {
            seen_admin = true;
            if mask & !0x101f01ff != 0 {
                return Err(IdentityDenied);
            }
            continue;
        }
        let name = crate::windows_interaction_pipe::sid_string(&sid)?;
        match name.as_str() {
            // The OS TrustedInstaller service retains elevated file custody.
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" => {
                if mask & !0x101f01ff != 0 {
                    return Err(IdentityDenied);
                }
            }
            // Windows' built-in read-only identities; rights are a subset of
            // READ_CONTROL | SYNCHRONIZE | FILE_GENERIC_READ/EXECUTE, or GR/GX.
            "S-1-5-32-545" | "S-1-15-2-1" | "S-1-15-2-2" => {
                if mask & !0xa01200a9 != 0 {
                    return Err(IdentityDenied);
                }
            }
            // Creator Owner must only be an inherit-only template.
            "S-1-3-0" => {
                if ace[1] & 0x08 == 0 || mask & !0x101f01ff != 0 {
                    return Err(IdentityDenied);
                }
            }
            _ => return Err(IdentityDenied),
        }
    }
    if !seen_system || !seen_admin {
        return Err(IdentityDenied);
    }
    Ok(())
}
