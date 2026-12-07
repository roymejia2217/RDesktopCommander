//! Local SAM admission using standard Windows account and NetAPI interfaces.
//! Never accepts a group, service account, remote domain or disabled user.
use super::*;
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER},
    NetworkManagement::NetManagement::{
        NetApiBufferFree, NetUserGetInfo, NetUserGetLocalGroups, LG_INCLUDE_INDIRECT,
        LOCALGROUP_USERS_INFO_0, UF_ACCOUNTDISABLE, UF_LOCKOUT, UF_NORMAL_ACCOUNT,
        UF_PASSWD_NOTREQD, USER_INFO_4, USER_PRIV_ADMIN, USER_PRIV_USER,
    },
    Security::{
        EqualSid, IsValidSid, IsWellKnownSid, LookupAccountNameW, LookupAccountSidW, SidTypeUser,
        WinBuiltinAdministratorsSid,
    },
    System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW},
};
/// Owns the non-null buffer returned by the Windows NetAPI. No Rust reference
/// to an entire FFI structure is constructed from a nullable out parameter.
struct NetBuffer(ptr::NonNull<u8>);
impl NetBuffer {
    /// # Safety
    /// `raw` must be null or a live, uniquely owned allocation returned by
    /// NetAPI that may be freed exactly once with NetApiBufferFree.
    unsafe fn from_result(status: u32, raw: *mut u8) -> Result<Option<Self>, IdentityDenied> {
        // NetUserGetLocalGroups may return an allocated buffer even on error.
        // Take custody before interpreting the status so all paths free it.
        let owned = ptr::NonNull::new(raw).map(Self);
        if status != 0 {
            return Err(IdentityDenied);
        }
        Ok(owned)
    }
}
impl Drop for NetBuffer {
    fn drop(&mut self) {
        // SAFETY: only buffers returned by the NetAPI enter this owner.
        unsafe { NetApiBufferFree(self.0.as_ptr().cast()) };
    }
}
fn wide_name(pointer: *const u16, max: usize) -> Result<Vec<u16>, IdentityDenied> {
    if pointer.is_null() {
        return Err(IdentityDenied);
    }
    let mut name = Vec::with_capacity(max + 1);
    for i in 0..=max {
        let value = unsafe { *pointer.add(i) };
        if value == 0 {
            if name.is_empty() {
                return Err(IdentityDenied);
            }
            name.push(0);
            return Ok(name);
        }
        if i == max {
            return Err(IdentityDenied);
        }
        name.push(value);
    }
    Err(IdentityDenied)
}
fn account_name(sid: &[u8]) -> Result<Vec<u16>, IdentityDenied> {
    if unsafe { IsValidSid(sid.as_ptr().cast_mut().cast()) } == 0 {
        return Err(IdentityDenied);
    }
    let (mut name_len, mut domain_len, mut kind) = (0u32, 0u32, 0i32);
    let first = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_ptr().cast_mut().cast(),
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        )
    };
    if first != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || !(2..=257).contains(&name_len)
        || !(2..=257).contains(&domain_len)
    {
        return Err(IdentityDenied);
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    if unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_ptr().cast_mut().cast(),
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } == 0
        || kind != SidTypeUser
        || name_len == 0
        || domain_len == 0
        || name.get(name_len as usize) != Some(&0)
        || domain.get(domain_len as usize) != Some(&0)
    {
        return Err(IdentityDenied);
    }
    let mut computer = [0u16; 256];
    let mut length = computer.len() as u32;
    if unsafe { GetComputerNameExW(ComputerNameNetBIOS, computer.as_mut_ptr(), &mut length) } == 0
        || length == 0
        || length >= computer.len() as u32
    {
        return Err(IdentityDenied);
    }
    let computer = String::from_utf16(&computer[..length as usize]).map_err(|_| IdentityDenied)?;
    let domain = String::from_utf16(&domain[..domain_len as usize]).map_err(|_| IdentityDenied)?;
    if !domain.eq_ignore_ascii_case(&computer) {
        return Err(IdentityDenied);
    }
    name.truncate(name_len as usize + 1);
    Ok(name)
}
fn admin_alias(name: &[u16]) -> Result<bool, IdentityDenied> {
    let (mut sid_size, mut domain_size, mut usage) = (0u32, 0u32, 0i32);
    let result = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            ptr::null_mut(),
            &mut sid_size,
            ptr::null_mut(),
            &mut domain_size,
            &mut usage,
        )
    };
    if result != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || !(12..=128).contains(&sid_size)
        || domain_size > 257
    {
        return Err(IdentityDenied);
    }
    let mut sid = vec![0u8; sid_size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut usage,
        )
    } == 0
    {
        return Err(IdentityDenied);
    }
    Ok(unsafe { IsWellKnownSid(sid.as_mut_ptr().cast(), WinBuiltinAdministratorsSid) } != 0)
}
fn role_allows_privilege(value: u32, require_standard: bool) -> bool {
    value == USER_PRIV_USER || (!require_standard && value == USER_PRIV_ADMIN)
}
fn user_flags_eligible(flags: u32, privilege: u32, require_standard: bool) -> bool {
    flags & UF_NORMAL_ACCOUNT != 0
        && flags & (UF_ACCOUNTDISABLE | UF_LOCKOUT) == 0
        && (!require_standard || flags & UF_PASSWD_NOTREQD == 0)
        && role_allows_privilege(privilege, require_standard)
}

pub(super) fn validate_local_user(
    sid: &[u8],
    require_standard: bool,
) -> Result<(), IdentityDenied> {
    validate_local_user_status(sid, require_standard, false)
}
pub(super) fn validate_local_user_status(
    sid: &[u8],
    require_standard: bool,
    allow_disabled: bool,
) -> Result<(), IdentityDenied> {
    let name = account_name(sid)?;
    let mut raw = ptr::null_mut();
    let status = unsafe { NetUserGetInfo(ptr::null(), name.as_ptr(), 4, &mut raw) };
    // SAFETY: `raw` is the out parameter of this NetUserGetInfo call.
    let user = unsafe { NetBuffer::from_result(status, raw) }?.ok_or(IdentityDenied)?;
    // SAFETY: successful NetUserGetInfo(level 4) guarantees a USER_INFO_4
    // allocation, retained by `user`. Read only initialized documented fields;
    // do not form a reference to the full structure or its padding.
    let info = user.0.cast::<USER_INFO_4>().as_ptr();
    let observed_sid = unsafe { ptr::addr_of!((*info).usri4_user_sid).read_unaligned() };
    let flags = unsafe { ptr::addr_of!((*info).usri4_flags).read_unaligned() };
    let privilege = unsafe { ptr::addr_of!((*info).usri4_priv).read_unaligned() };
    if observed_sid.is_null()
        || unsafe { IsValidSid(observed_sid) } == 0
        || unsafe { EqualSid(observed_sid, sid.as_ptr().cast_mut().cast()) } == 0
        || !((allow_disabled
            && require_standard
            && flags & UF_ACCOUNTDISABLE != 0
            && privilege == windows_sys::Win32::NetworkManagement::NetManagement::USER_PRIV_GUEST
            && user_flags_eligible(flags & !UF_ACCOUNTDISABLE, USER_PRIV_USER, true))
            || user_flags_eligible(
                if allow_disabled {
                    flags & !UF_ACCOUNTDISABLE
                } else {
                    flags
                },
                privilege,
                require_standard,
            ))
    {
        return Err(IdentityDenied);
    }
    // Check indirect local-group membership; an administrator cannot become
    // the independently authenticated low-privilege operator.
    if require_standard {
        let (mut raw, mut read, mut total) = (ptr::null_mut(), 0u32, 0u32);
        let status = unsafe {
            NetUserGetLocalGroups(
                ptr::null(),
                name.as_ptr(),
                0,
                LG_INCLUDE_INDIRECT,
                &mut raw,
                65536,
                &mut read,
                &mut total,
            )
        };
        // SAFETY: `raw` is the out parameter of this NetUserGetLocalGroups call.
        let groups = unsafe { NetBuffer::from_result(status, raw) }?;
        if read > 64 || total != read {
            return Err(IdentityDenied);
        }
        if read == 0 {
            return Ok(());
        }
        let groups = groups.ok_or(IdentityDenied)?;
        for index in 0..read as usize {
            // SAFETY: successful level-0 NetUserGetLocalGroups returns the
            // reported array, retained by `groups` until all entries are read.
            let item = unsafe {
                groups
                    .0
                    .cast::<LOCALGROUP_USERS_INFO_0>()
                    .as_ptr()
                    .add(index)
            };
            let group_name = unsafe { ptr::addr_of!((*item).lgrui0_name).read_unaligned() };
            let group = wide_name(group_name, 256)?;
            if admin_alias(&group)? {
                return Err(IdentityDenied);
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netapi_buffer_admission_requires_success_and_nonnull_for_required_data() {
        use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferAllocate;
        assert!(unsafe { NetBuffer::from_result(0, ptr::null_mut()) }
            .unwrap()
            .is_none());
        assert!(unsafe { NetBuffer::from_result(1, ptr::null_mut()) }.is_err());
        for status in [0, 1] {
            let mut raw = ptr::null_mut();
            assert_eq!(unsafe { NetApiBufferAllocate(64, &mut raw) }, 0);
            assert!(!raw.is_null());
            let result = unsafe { NetBuffer::from_result(status, raw.cast()) };
            if status == 0 {
                assert!(result.unwrap().is_some());
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    #[ignore = "reads only the real local interactive worker account supplied by the acceptance harness"]
    fn real_local_worker_account_sid_is_verified_against_windows_sam() {
        let worker = std::env::var("RDC_TEST_LOCAL_WORKER_SID").unwrap();
        let bytes = crate::windows_interaction_authorization::parse_account_sid(&worker).unwrap();
        validate_local_user(&bytes, false).unwrap();
        println!("WINDOWS_INTERACTION_LOCAL_WORKER_SAM_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "requires two separately provisioned real local SAM accounts; read-only, selected by trusted acceptance environment"]
    fn real_local_operator_and_worker_accounts_are_independently_admitted() {
        let operator = std::env::var("RDC_TEST_LOCAL_OPERATOR_SID").unwrap();
        let worker = std::env::var("RDC_TEST_LOCAL_WORKER_SID").unwrap();
        let pair = IdentityPair::from_text(&operator, &worker).unwrap();
        super::super::validate_selected_identities(&pair).unwrap();
        // Exercise the exact public read-only commissioning preflight with
        // two independently existing SAM accounts, not fixture SID strings.
        super::super::check_provisioned_identities(&operator, &worker).unwrap();
        assert!(super::super::check_provisioned_identities(&operator, &operator).is_err());
        assert!(validate_local_user(&pair.operator, false).is_ok());
        assert!(validate_local_user(&pair.operator, true).is_ok());
        assert!(validate_local_user(&pair.worker, false).is_ok());
        println!("WINDOWS_INTERACTION_LOCAL_IDENTITY_ADMISSION_PASS_NONRELEASE");
    }

    #[test]
    fn password_optional_sam_flag_is_denied_for_a_normal_standard_operator() {
        let normal = UF_NORMAL_ACCOUNT;
        assert!(user_flags_eligible(normal, USER_PRIV_USER, true));
        assert!(!user_flags_eligible(
            normal | UF_PASSWD_NOTREQD,
            USER_PRIV_USER,
            true
        ));
        assert!(user_flags_eligible(
            normal | UF_PASSWD_NOTREQD,
            USER_PRIV_USER,
            false
        ));
        assert!(!user_flags_eligible(
            normal | UF_ACCOUNTDISABLE,
            USER_PRIV_USER,
            true
        ));
        assert!(!user_flags_eligible(
            normal | UF_LOCKOUT,
            USER_PRIV_USER,
            true
        ));
        assert!(!user_flags_eligible(normal, USER_PRIV_ADMIN, true));
        assert!(!user_flags_eligible(0, USER_PRIV_USER, true));
    }

    #[test]
    fn only_worker_role_may_bind_an_administrative_local_user_identity() {
        use windows_sys::Win32::NetworkManagement::NetManagement::USER_PRIV_GUEST;
        assert!(role_allows_privilege(USER_PRIV_USER, true));
        assert!(role_allows_privilege(USER_PRIV_USER, false));
        assert!(!role_allows_privilege(USER_PRIV_ADMIN, true));
        assert!(role_allows_privilege(USER_PRIV_ADMIN, false));
        assert!(!role_allows_privilege(USER_PRIV_GUEST, true));
        assert!(!role_allows_privilege(USER_PRIV_GUEST, false));
    }

    #[test]
    fn unknown_or_non_user_sid_cannot_be_admitted_to_local_identity_policy() {
        let missing = super::super::IdentityPair::from_text(
            "S-1-5-21-10-20-30-1001",
            "S-1-5-21-10-20-30-1002",
        )
        .unwrap();
        assert!(validate_local_user(&missing.operator, true).is_err());
        assert!(validate_local_user(&missing.worker, false).is_err());
    }
}
