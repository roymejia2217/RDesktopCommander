//! Verify a Windows-installer-owned ordinary MCP runtime without requiring
//! a protected *admin-only* ACL that prevents the limited WTS user reading it.
//!
//! All write-capable allow ACEs must belong to OS privileged identities.
//! Inherited read-only user ACEs are valid: they are the standard Program
//! Files baseline. Access is examined on pinned FILE HANDLES, not paths.
//! This does not approve unsigned payload bytes or admit a Computer Use grant.
use crate::IdentityDenied;
use std::{
    ffi::c_void,
    os::windows::io::{AsRawHandle, BorrowedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        GetLengthSid, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsValidSid,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    },
};

// OS-defined owner identities; TrustedInstaller has a deterministic per-name
// service SID. No arbitrary installer-defined account or foreign owner passes.
const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
const CREATOR_OWNER: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
const TRUSTED_INSTALLER: &[u32] = &[
    80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
];
// All bits that can write file or directory data, metadata or security.
// In particular include DELETE, DELETE_CHILD and WRITE_DAC/OWNER, plus
// GENERIC_ALL/WRITE and MAXIMUM_ALLOWED; do not confuse GENERIC_READ with
// a mutation permission.
const WRITABLE: u32 = 0x1000_0000
    | 0x4000_0000
    | 0x0200_0000
    | 0x0100_0000
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040
    | 0x0000_0100;

fn service_sid() -> Vec<u8> {
    let mut result = vec![1, TRUSTED_INSTALLER.len() as u8, 0, 0, 0, 0, 0, 5];
    for subauthority in TRUSTED_INSTALLER {
        result.extend_from_slice(&subauthority.to_le_bytes());
    }
    result
}

pub(crate) struct ReadonlyOrdinaryAcl;
impl ReadonlyOrdinaryAcl {
    pub(crate) fn verify_handle(handle: BorrowedHandle<'_>) -> Result<(), IdentityDenied> {
        struct Descriptor(*mut c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { LocalFree(self.0) };
                }
            }
        }
        let mut owner = ptr::null_mut();
        let mut acl = ptr::null_mut();
        let mut raw = ptr::null_mut();
        // A successful native GetSecurityInfo returns a self-relative,
        // LocalFree-owned descriptor; pin until all ACE bytes are copied.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut acl,
                ptr::null_mut(),
                &mut raw,
            )
        };
        let owned = Descriptor(raw);
        if status != 0 || raw.is_null() || owner.is_null() || acl.is_null() {
            return Err(IdentityDenied);
        }
        Self::verify_descriptor(owned.0)
    }

    pub(crate) fn verify_descriptor(descriptor: *mut c_void) -> Result<(), IdentityDenied> {
        if descriptor.is_null() {
            return Err(IdentityDenied);
        }
        let mut owner = ptr::null_mut();
        let mut owner_defaulted = 0;
        if unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted) } == 0
            || owner.is_null()
            || unsafe { IsValidSid(owner) } == 0
            || owner_defaulted != 0
        {
            return Err(IdentityDenied);
        }
        let length = unsafe { GetLengthSid(owner) } as usize;
        if !(12..=68).contains(&length) {
            return Err(IdentityDenied);
        }
        let sid = unsafe { std::slice::from_raw_parts(owner.cast::<u8>(), length) };
        if sid != SYSTEM && sid != ADMINS && sid != service_sid().as_slice() {
            return Err(IdentityDenied);
        }

        let mut present = 0;
        let mut defaulted = 0;
        let mut acl = ptr::null_mut();
        if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) }
            == 0
            || present == 0
            || acl.is_null()
            || defaulted != 0
        {
            return Err(IdentityDenied);
        }
        let aces = unsafe { crate::windows_acl_snapshot::copy_installer_aces(descriptor, acl)? };
        if aces.is_empty() {
            return Err(IdentityDenied);
        }
        let mut has_privileged_owner = false;
        for ace in aces {
            if ace.len() < 16 {
                return Err(IdentityDenied);
            }
            let typ = ace[0];
            // ACCESS_ALLOWED_ACE or ACCESS_DENIED_ACE only. Object /
            // callback ACEs cannot silently grant undiscovered write rights.
            if typ != 0 && typ != 1 {
                return Err(IdentityDenied);
            }
            let length = u16::from_le_bytes([ace[2], ace[3]]) as usize;
            let mask = u32::from_le_bytes(ace[4..8].try_into().map_err(|_| IdentityDenied)?);
            let member = &ace[8..];
            if length != ace.len()
                || crate::token_policy::bounded_sid_bytes(member) != Some(member.len())
            {
                return Err(IdentityDenied);
            }
            if typ == 0 && member == sid && mask & (0x0002_0000 | WRITABLE) != 0 {
                has_privileged_owner = true;
            }
            if typ != 0 || mask & WRITABLE == 0 {
                continue;
            }
            // CreatorOwner is an inheritance-template SID, and may carry
            // full rights ONLY when the ACE cannot apply to this object.
            let inherit_only = ace[1] & 0x08 != 0;
            if member == SYSTEM
                || member == ADMINS
                || member == service_sid().as_slice()
                || (member == CREATOR_OWNER && inherit_only)
            {
                continue;
            }
            return Err(IdentityDenied);
        }
        // A valid owner without any usable privileged management rights
        // could strand the installed payload during rollback/uninstall.
        if !has_privileged_owner {
            return Err(IdentityDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "windows_ordinary_acl_tests.rs"]
mod tests;
