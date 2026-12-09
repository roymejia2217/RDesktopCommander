//! Tests run against Win32-created ACL descriptors, not string mockups.
use crate::windows_ordinary_acl::ReadonlyOrdinaryAcl;
use std::{ffi::c_void, ptr};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
struct OwnedDescriptor(*mut c_void);
impl Drop for OwnedDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}
fn descriptor(value: &str) -> OwnedDescriptor {
    let wide: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut raw,
                ptr::null_mut(),
            )
        },
        0,
        "Win32 SDDL parser must accept the fixture"
    );
    assert!(!raw.is_null());
    OwnedDescriptor(raw)
}
#[test]
fn native_acl_accepts_readonly_inherited_users_without_forcing_program_files_to_admin_only() {
    for sddl in [
        "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;S-1-5-32-545)",
        "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)(A;OICIIO;GA;;;CO)",
        "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;WD)(D;;GW;;;WD)",
    ] {
        let owner = descriptor(sddl);
        assert!(
            ReadonlyOrdinaryAcl::verify_descriptor(owner.0).is_ok(),
            "ordinary users must be able to read an OS protected installed executable"
        );
    }
}

#[test]
fn native_acl_denies_world_writable_or_user_owned_or_unbounded_entry_types() {
    for sddl in [
        "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GW;;;S-1-5-32-545)",
        "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)",
        "O:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;WD;;;WD)",
        "O:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;WD)",
        "O:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00040000;;;WD)",
        "O:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GW;;;CO)",
        "O:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;OICI;GW;;;CO)",
        "O:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-1-2-3-1234)",
        "O:SYD:(A;;GR;;;S-1-5-32-545)(A;;GR;;;WD)",
        "O:SYD:NO_ACCESS_CONTROL",
        "O:BUD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;S-1-5-32-545)",
    ] {
        let owner = descriptor(sddl);
        assert!(
            ReadonlyOrdinaryAcl::verify_descriptor(owner.0).is_err(),
            "unsafe installed executable owner or writer must deny admission"
        );
    }
}

#[test]
fn genuine_program_files_acl_is_observed_without_modifying_it() {
    use std::fs::OpenOptions;
    use std::os::windows::{fs::OpenOptionsExt, io::AsHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };
    let parent = crate::windows_ordinary_wts::OrdinaryWtsIssuer::system_program_files().unwrap();
    let installed = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ)
        .open(&parent)
        .unwrap();
    ReadonlyOrdinaryAcl::verify_handle(installed.as_handle()).unwrap();
    println!("T011_WINDOWS_PROGRAM_FILES_READONLY_DACL_PASS_NONRELEASE");
}
