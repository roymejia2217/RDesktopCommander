//! Fixed, product-owned Windows SAM operator lifecycle. A private installation
//! nonce, native LSA credential and durable SID receipt bind this account.
use super::*;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_operator_plan_refuses_foreign_or_ambiguous_account_names() {
        let p = OperatorAccountPlan::new("0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(p.name(), "rdcop-0123456789ab");
        assert!(p
            .comment_prefix()
            .starts_with("RDC:operator:v1:0123456789abcdef0123456789abcdef:"));
        assert!(OperatorAccountPlan::new("0123456789ABCDEF0123456789abcdef").is_err());
        assert!(OperatorAccountPlan::new("00000000000000000000000000000000").is_err());
    }
    #[test]
    fn account_ownership_record_rejects_duplicate_fields_and_wrong_sid() {
        let p = OperatorAccountPlan::new("0123456789abcdef0123456789abcdef").unwrap();
        let secret = OperatorSecret::from_ascii(&[b'Q'; 64]).unwrap();
        let pending = AccountReceipt::intent(&p, &secret);
        let bytes = pending.encode().unwrap();
        assert_eq!(AccountReceipt::parse(&bytes, &p).unwrap(), pending);
        let mut tampered = String::from_utf8(bytes).unwrap();
        tampered.insert_str(tampered.len() - 1, ",\"unknown\":1");
        assert!(AccountReceipt::parse(tampered.as_bytes(), &p).is_err());
        assert!(AccountReceipt::parse(b"{}", &p).is_err());
        assert!(pending.with_sid("S-1-5-18").is_err());
    }
}

use serde::{Deserialize, Serialize};

const ACCOUNT_RECEIPT_PENDING: &str = "interaction-operator-account.pending";
const ACCOUNT_RECEIPT_FINAL: &str = "interaction-operator-account.receipt";

#[derive(Debug, Clone)]
pub struct OperatorAccountPlan {
    instance: String,
    name: String,
    key: OperatorSecretKey,
}
impl OperatorAccountPlan {
    pub fn new(instance: &str) -> Result<Self, IdentityDenied> {
        let key = OperatorSecretKey::from_instance(instance)?;
        Ok(Self {
            instance: instance.to_owned(),
            name: format!("rdcop-{}", &instance[..12]),
            key,
        })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn comment_prefix(&self) -> String {
        format!("RDC:operator:v1:{}:", self.instance)
    }
    fn comment(&self, digest: &str) -> String {
        format!("{}{digest}", self.comment_prefix())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountReceipt {
    version: u8,
    instance: String,
    name: String,
    proof_digest: String,
    sid: Option<String>,
}
impl AccountReceipt {
    fn intent(plan: &OperatorAccountPlan, secret: &OperatorSecret) -> Self {
        Self {
            version: 1,
            instance: plan.instance.clone(),
            name: plan.name.clone(),
            proof_digest: secret.digest_for(&plan.instance),
            sid: None,
        }
    }
    fn with_sid(&self, sid: &str) -> Result<Self, IdentityDenied> {
        let sid_bytes = crate::windows_interaction_authorization::parse_account_sid(sid)?;
        if sid_bytes.len() < 24 {
            return Err(IdentityDenied);
        }
        let mut record = self.clone();
        record.sid = Some(sid.to_owned());
        Ok(record)
    }
    fn encode(&self) -> Result<Vec<u8>, IdentityDenied> {
        serde_json::to_vec(self).map_err(|_| IdentityDenied)
    }
    fn parse(bytes: &[u8], plan: &OperatorAccountPlan) -> Result<Self, IdentityDenied> {
        if bytes.is_empty() || bytes.len() > 512 {
            return Err(IdentityDenied);
        }
        let record: Self = serde_json::from_slice(bytes).map_err(|_| IdentityDenied)?;
        if record.version != 1
            || record.instance != plan.instance
            || record.name != plan.name
            || record.proof_digest.len() != 64
            || !record
                .proof_digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || record.sid.as_deref().is_some_and(|sid| {
                crate::windows_interaction_authorization::parse_account_sid(sid).is_err()
            })
            || record.encode()? != bytes
        {
            return Err(IdentityDenied);
        }
        Ok(record)
    }
}

use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER},
    NetworkManagement::NetManagement::{
        NERR_UserNotFound, NetApiBufferFree, NetLocalGroupAddMembers, NetUserAdd, NetUserDel,
        NetUserGetInfo, NetUserSetInfo, LOCALGROUP_MEMBERS_INFO_0, UF_ACCOUNTDISABLE,
        UF_DONT_EXPIRE_PASSWD, UF_NORMAL_ACCOUNT, UF_SCRIPT, USER_INFO_1, USER_INFO_1008,
        USER_INFO_4, USER_PRIV_GUEST, USER_PRIV_USER,
    },
    Security::{
        CreateWellKnownSid, GetLengthSid, IsValidSid, LookupAccountSidW, SidTypeAlias,
        WinBuiltinUsersSid, SECURITY_MAX_SID_SIZE,
    },
};

struct NetOwned(*mut u8);
impl Drop for NetOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { NetApiBufferFree(self.0.cast()) };
        }
    }
}
#[derive(Clone)]
struct ObservedAccount {
    sid: Vec<u8>,
    flags: u32,
    comment: String,
}
fn w(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn wide_at(pointer: *const u16) -> Result<String, IdentityDenied> {
    if pointer.is_null() {
        return Err(IdentityDenied);
    }
    let mut chars = Vec::new();
    for i in 0..=192 {
        let unit = unsafe { *pointer.add(i) };
        if unit == 0 {
            return String::from_utf16(&chars).map_err(|_| IdentityDenied);
        }
        if i == 192 {
            return Err(IdentityDenied);
        }
        chars.push(unit);
    }
    Err(IdentityDenied)
}
fn observe_account(plan: &OperatorAccountPlan) -> Result<Option<ObservedAccount>, IdentityDenied> {
    let mut raw = ptr::null_mut();
    let name = w(plan.name());
    let status = unsafe { NetUserGetInfo(ptr::null(), name.as_ptr(), 4, &mut raw) };
    let owner = NetOwned(raw);
    if status == NERR_UserNotFound && owner.0.is_null() {
        return Ok(None);
    }
    if status != 0 || owner.0.is_null() {
        return Err(IdentityDenied);
    }
    // Level-4 success guarantees an initialized USER_INFO_4 buffer.
    let info = owner.0.cast::<USER_INFO_4>();
    let sid = unsafe { ptr::addr_of!((*info).usri4_user_sid).read_unaligned() };
    let flags = unsafe { ptr::addr_of!((*info).usri4_flags).read_unaligned() };
    let privilege = unsafe { ptr::addr_of!((*info).usri4_priv).read_unaligned() };
    let comment = unsafe { ptr::addr_of!((*info).usri4_comment).read_unaligned() };
    if sid.is_null()
        || unsafe { IsValidSid(sid) } == 0
        || (privilege != USER_PRIV_USER
            && !(privilege == USER_PRIV_GUEST && flags & UF_ACCOUNTDISABLE != 0))
    {
        return Err(IdentityDenied);
    }
    let length = unsafe { GetLengthSid(sid) };
    if !(24..=SECURITY_MAX_SID_SIZE).contains(&length) {
        return Err(IdentityDenied);
    }
    let bytes = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), length as usize) }.to_vec();
    Ok(Some(ObservedAccount {
        sid: bytes,
        flags,
        comment: wide_at(comment)?,
    }))
}

fn verify_observation(
    plan: &OperatorAccountPlan,
    record: &AccountReceipt,
    account: &ObservedAccount,
) -> Result<(), IdentityDenied> {
    if account.comment != plan.comment(&record.proof_digest)
        || account.flags & UF_NORMAL_ACCOUNT == 0
        || account.flags & windows_sys::Win32::NetworkManagement::NetManagement::UF_PASSWD_NOTREQD
            != 0
        || record
            .sid
            .as_deref()
            .is_some_and(|value| sid_string(&account.sid).ok().as_deref() != Some(value))
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn users_group_name() -> Result<Vec<u16>, IdentityDenied> {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut size = sid.len() as u32;
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinUsersSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
        || size < 12
    {
        return Err(IdentityDenied);
    }
    let (mut name_len, mut domain_len, mut use_type) = (0u32, 0u32, 0i32);
    let first = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_mut_ptr().cast(),
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut use_type,
        )
    };
    if first != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || !(2..=256).contains(&name_len)
        || !(2..=256).contains(&domain_len)
    {
        return Err(IdentityDenied);
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    if unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_mut_ptr().cast(),
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut use_type,
        )
    } == 0
        || use_type != SidTypeAlias
        || name.get(name_len as usize) != Some(&0)
    {
        return Err(IdentityDenied);
    }
    Ok(name)
}

fn create_disabled_account(
    plan: &OperatorAccountPlan,
    record: &AccountReceipt,
    secret: &OperatorSecret,
) -> Result<(), IdentityDenied> {
    let mut name = w(&plan.name);
    let mut comment = w(&plan.comment(&record.proof_digest));
    let info = USER_INFO_1 {
        usri1_name: name.as_mut_ptr(),
        usri1_password: ptr::null_mut(),
        usri1_priv: USER_PRIV_USER,
        usri1_comment: comment.as_mut_ptr(),
        usri1_flags: UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_ACCOUNTDISABLE | UF_DONT_EXPIRE_PASSWD,
        ..Default::default()
    };
    let mut parameter_error = 0u32;
    let result = secret.with_nul_terminated(|password| {
        let mut supplied = info;
        supplied.usri1_password = password;
        unsafe {
            NetUserAdd(
                ptr::null(),
                1,
                (&raw const supplied).cast::<u8>(),
                &mut parameter_error,
            )
        }
    });
    if result != 0 {
        return Err(IdentityDenied);
    }
    let account = observe_account(plan)?.ok_or(IdentityDenied)?;
    verify_observation(plan, record, &account)?;
    if account.flags & UF_ACCOUNTDISABLE == 0 {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn join_standard_users(account: &ObservedAccount) -> Result<(), IdentityDenied> {
    let group = users_group_name()?;
    let member = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: account.sid.as_ptr().cast_mut().cast(),
    };
    if unsafe {
        NetLocalGroupAddMembers(
            ptr::null(),
            group.as_ptr(),
            0,
            (&raw const member).cast(),
            1,
        )
    } != 0
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn set_account_disabled(plan: &OperatorAccountPlan, disable: bool) -> Result<(), IdentityDenied> {
    let account = observe_account(plan)?.ok_or(IdentityDenied)?;
    let flags = if disable {
        account.flags | UF_ACCOUNTDISABLE
    } else {
        account.flags & !UF_ACCOUNTDISABLE
    };
    let changes = USER_INFO_1008 {
        usri1008_flags: flags,
    };
    if unsafe {
        NetUserSetInfo(
            ptr::null(),
            w(&plan.name).as_ptr(),
            1008,
            (&raw const changes).cast(),
            ptr::null_mut(),
        )
    } != 0
    {
        return Err(IdentityDenied);
    }
    let current = observe_account(plan)?.ok_or(IdentityDenied)?;
    if (current.flags & UF_ACCOUNTDISABLE != 0) != disable || current.sid != account.sid {
        return Err(IdentityDenied);
    }
    Ok(())
}

fn is_standard_users_member(plan: &OperatorAccountPlan) -> Result<bool, IdentityDenied> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetUserGetLocalGroups, LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0,
    };
    let group = users_group_name()?;
    let group_text = String::from_utf16(&group[..group.len() - 1]).map_err(|_| IdentityDenied)?;
    let mut raw = ptr::null_mut();
    let (mut count, mut total) = (0u32, 0u32);
    let status = unsafe {
        NetUserGetLocalGroups(
            ptr::null(),
            w(&plan.name).as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut raw,
            65536,
            &mut count,
            &mut total,
        )
    };
    let owner = NetOwned(raw);
    if status != 0 || count > 64 || count != total || (count != 0 && owner.0.is_null()) {
        return Err(IdentityDenied);
    }
    for index in 0..count {
        let element = unsafe {
            owner
                .0
                .cast::<LOCALGROUP_USERS_INFO_0>()
                .add(index as usize)
        };
        let name = unsafe { (*element).lgrui0_name };
        if wide_at(name)?.eq_ignore_ascii_case(&group_text) {
            return Ok(true);
        }
    }
    Ok(false)
}
fn read_record(
    root: &Path,
    filename: &str,
    plan: &OperatorAccountPlan,
) -> Result<Option<AccountReceipt>, IdentityDenied> {
    let path = root.join(filename);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(IdentityDenied),
        Ok(_) => (),
    }
    let mut pinned = enrollment::admin_pin(&path, false)?;
    let mut bytes = Vec::new();
    (&mut pinned)
        .take(513)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityDenied)?;
    AccountReceipt::parse(&bytes, plan).map(Some)
}
fn save_record(root: &Path, name: &str, record: &AccountReceipt) -> Result<(), IdentityDenied> {
    enrollment::new_file(&root.join(name), &record.encode()?)
}
fn remove_record(
    root: &Path,
    name: &str,
    plan: &OperatorAccountPlan,
) -> Result<(), IdentityDenied> {
    // Exclusively pin the precise receipt and delete through its OS handle,
    // not a second pathname lookup that could race with replacement.
    let mut owned = OpenOptions::new()
        .read(true)
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root.join(name))
        .map_err(|_| IdentityDenied)?;
    verify_receipt_file(&owned)?;
    let mut bytes = Vec::new();
    (&mut owned)
        .take(513)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityDenied)?;
    AccountReceipt::parse(&bytes, plan)?;
    delete_receipt(owned)?;
    enrollment::absent(&root.join(name))
}

fn verify_receipts(
    plan: &OperatorAccountPlan,
    pending: Option<&AccountReceipt>,
    final_record: Option<&AccountReceipt>,
) -> Result<(), IdentityDenied> {
    if pending.is_some_and(|p| p.sid.is_some())
        || final_record.is_some_and(|p| p.sid.is_none())
        || matches!((pending, final_record), (Some(p), Some(f))
            if p.instance != f.instance || p.name != f.name || p.proof_digest != f.proof_digest)
    {
        return Err(IdentityDenied);
    }
    let _ = plan;
    Ok(())
}
fn prove_lsa(
    vault: &LocalOperatorVault,
    plan: &OperatorAccountPlan,
    record: &AccountReceipt,
) -> Result<OperatorSecret, IdentityDenied> {
    let secret = vault.load(&plan.key)?.ok_or(IdentityDenied)?;
    if secret.digest_for(&plan.instance) != record.proof_digest {
        return Err(IdentityDenied);
    }
    Ok(secret)
}

/// Native account+LSA+receipt transaction. A crash before receipt
/// publication leaves only a disabled account; recovery validates its
/// cryptographic comment against the earlier durable LSA/intent.
fn provision_at(root: &Path, plan: &OperatorAccountPlan) -> Result<String, IdentityDenied> {
    let _root = enrollment::admin_pin(root, true)?;
    let vault = LocalOperatorVault::open_protected()?;
    let pending = read_record(root, ACCOUNT_RECEIPT_PENDING, plan)?;
    let finalized = read_record(root, ACCOUNT_RECEIPT_FINAL, plan)?;
    verify_receipts(plan, pending.as_ref(), finalized.as_ref())?;
    if let Some(final_record) = finalized {
        let _secret = prove_lsa(&vault, plan, &final_record)?;
        let actual = observe_account(plan)?.ok_or(IdentityDenied)?;
        verify_observation(plan, &final_record, &actual)?;
        identity::validate_pre_activation_operator(&actual.sid)?;
        if !is_standard_users_member(plan)? {
            return Err(IdentityDenied);
        }
        // Power loss after durable SID receipt but before enablement must
        // resume the same disabled SAM account, never adopt a new identity.
        if actual.flags & UF_ACCOUNTDISABLE != 0 {
            set_account_disabled(plan, false)?;
        }
        let ready = observe_account(plan)?.ok_or(IdentityDenied)?;
        verify_observation(plan, &final_record, &ready)?;
        identity::validate_pre_activation_operator(&ready.sid)?;
        if ready.flags & UF_ACCOUNTDISABLE != 0 || ready.sid != actual.sid {
            return Err(IdentityDenied);
        }
        if pending.is_some() {
            remove_record(root, ACCOUNT_RECEIPT_PENDING, plan)?;
        }
        return sid_string(&ready.sid);
    }

    let mut generated = None;
    let intent = match pending {
        Some(existing) => {
            let _ = prove_lsa(&vault, plan, &existing)?;
            existing
        }
        None => {
            if observe_account(plan)?.is_some() || vault.load(&plan.key)?.is_some() {
                return Err(IdentityDenied);
            }
            let secret = OperatorSecret::generate()?;
            let receipt = AccountReceipt::intent(plan, &secret);
            save_record(root, ACCOUNT_RECEIPT_PENDING, &receipt)?;
            generated = Some(secret);
            receipt
        }
    };
    if let Some(ref mut secret) = generated {
        vault.store_new(&plan.key, secret)?;
    }
    let secret = prove_lsa(&vault, plan, &intent)?;
    let original = observe_account(plan)?;
    if original.is_none() {
        create_disabled_account(plan, &intent, &secret)?;
    }
    let account = observe_account(plan)?.ok_or(IdentityDenied)?;
    verify_observation(plan, &intent, &account)?;
    if account.flags & UF_ACCOUNTDISABLE == 0 {
        return Err(IdentityDenied);
    }
    identity::validate_pre_activation_operator(&account.sid)?;
    if !is_standard_users_member(plan)? {
        join_standard_users(&account)?;
    }
    if !is_standard_users_member(plan)? {
        return Err(IdentityDenied);
    }
    let sid = sid_string(&account.sid)?;
    let bound = intent.with_sid(&sid)?;
    save_record(root, ACCOUNT_RECEIPT_FINAL, &bound)?;
    set_account_disabled(plan, false)?;
    let active = observe_account(plan)?.ok_or(IdentityDenied)?;
    verify_observation(plan, &bound, &active)?;
    identity::validate_pre_activation_operator(&active.sid)?;
    remove_record(root, ACCOUNT_RECEIPT_PENDING, plan)?;
    Ok(sid)
}

fn profile_exists(sid: &str) -> Result<bool, IdentityDenied> {
    use windows_sys::Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        System::Registry::{RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ},
    };
    let path = w(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    ));
    let mut key: HKEY = ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if status != 0 || key.is_null() {
        return Err(IdentityDenied);
    }
    unsafe { RegCloseKey(key) };
    Ok(true)
}
fn retire_exact_profile(sid: &str) -> Result<(), IdentityDenied> {
    use windows_sys::Win32::UI::Shell::DeleteProfileW;
    if !profile_exists(sid)? {
        return Ok(());
    }
    if unsafe { DeleteProfileW(w(sid).as_ptr(), ptr::null(), ptr::null()) } == 0 {
        return Err(IdentityDenied);
    }
    if profile_exists(sid)? {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn retire_at(root: &Path, plan: &OperatorAccountPlan) -> Result<bool, IdentityDenied> {
    let _root = enrollment::admin_pin(root, true)?;
    let vault = LocalOperatorVault::open_protected()?;
    let pending = read_record(root, ACCOUNT_RECEIPT_PENDING, plan)?;
    let final_record = read_record(root, ACCOUNT_RECEIPT_FINAL, plan)?;
    verify_receipts(plan, pending.as_ref(), final_record.as_ref())?;
    let Some(record) = final_record.as_ref().or(pending.as_ref()) else {
        if observe_account(plan)?.is_some() || vault.load(&plan.key)?.is_some() {
            return Err(IdentityDenied);
        }
        return Ok(false);
    };
    let secret = vault.load(&plan.key)?;
    if secret
        .as_ref()
        .is_some_and(|value| value.digest_for(&plan.instance) != record.proof_digest)
    {
        return Err(IdentityDenied);
    }
    let account = observe_account(plan)?;
    if let Some(ref observed) = account {
        if secret.is_none() {
            return Err(IdentityDenied);
        }
        verify_observation(plan, record, observed)?;
        identity::validate_pre_activation_operator(&observed.sid)?;
        if final_record.is_none() && observed.flags & UF_ACCOUNTDISABLE == 0 {
            return Err(IdentityDenied);
        }
        if observed.flags & UF_ACCOUNTDISABLE == 0 {
            set_account_disabled(plan, true)?;
        }
        let rechecked = observe_account(plan)?.ok_or(IdentityDenied)?;
        verify_observation(plan, record, &rechecked)?;
        if rechecked.flags & UF_ACCOUNTDISABLE == 0 {
            return Err(IdentityDenied);
        }
        if unsafe { NetUserDel(ptr::null(), w(&plan.name).as_ptr()) } != 0 {
            return Err(IdentityDenied);
        }
        if observe_account(plan)?.is_some() {
            return Err(IdentityDenied);
        }
    }

    // A user profile is an SID-owned Windows object, not a directory to
    // recursively delete by name. DeleteProfileW refuses loaded profiles.
    if let Some(sid) = record.sid.as_deref() {
        retire_exact_profile(sid)?;
    } else if let Some(ref observed) = account {
        retire_exact_profile(&sid_string(&observed.sid)?)?;
    }
    if let Some(ref secret) = secret {
        vault.erase_if_matching(&plan.key, secret)?;
    }
    if vault.load(&plan.key)?.is_some() {
        return Err(IdentityDenied);
    }
    if final_record.is_some() {
        remove_record(root, ACCOUNT_RECEIPT_FINAL, plan)?;
    }
    if pending.is_some() {
        remove_record(root, ACCOUNT_RECEIPT_PENDING, plan)?;
    }
    Ok(true)
}
fn plan_from_owned_record(root: &Path) -> Result<Option<OperatorAccountPlan>, IdentityDenied> {
    for name in [ACCOUNT_RECEIPT_FINAL, ACCOUNT_RECEIPT_PENDING] {
        let path = root.join(name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(IdentityDenied),
            Ok(_) => (),
        }
        let mut file = enrollment::admin_pin(&path, false)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(513)
            .read_to_end(&mut bytes)
            .map_err(|_| IdentityDenied)?;
        let untrusted: AccountReceipt =
            serde_json::from_slice(&bytes).map_err(|_| IdentityDenied)?;
        let plan = OperatorAccountPlan::new(&untrusted.instance)?;
        AccountReceipt::parse(&bytes, &plan)?;
        return Ok(Some(plan));
    }
    Ok(None)
}
fn require_no_interaction_service() -> Result<(), IdentityDenied> {
    let manager = manager()?;
    if open_existing(&manager, LAUNCHER)?.is_some() || open_existing(&manager, HOST)?.is_some() {
        return Err(IdentityDenied);
    }
    Ok(())
}
/// Bind the per-installation local TLS issuer to an already activated,
/// receipt-owned, unprivileged SAM operator. Never accept a caller-supplied SID.
pub(super) fn verify_owned_operator_instance(
    private: &Path,
    instance: &str,
) -> Result<Vec<u8>, IdentityDenied> {
    let plan = OperatorAccountPlan::new(instance)?;
    let record = read_record(private, ACCOUNT_RECEIPT_FINAL, &plan)?.ok_or(IdentityDenied)?;
    if record.sid.is_none() || read_record(private, ACCOUNT_RECEIPT_PENDING, &plan)?.is_some() {
        return Err(IdentityDenied);
    }
    let actual = observe_account(&plan)?.ok_or(IdentityDenied)?;
    verify_observation(&plan, &record, &actual)?;
    identity::validate_pre_activation_operator(&actual.sid)?;
    if actual.flags & UF_ACCOUNTDISABLE != 0 || !is_standard_users_member(&plan)? {
        return Err(IdentityDenied);
    }
    Ok(actual.sid)
}

/// Called by the installed native coordinator before binding the independent
/// role SID to its existing policy; no manual account/password input.
pub fn provision_installed_operator(instance: &str) -> Result<String, IdentityDenied> {
    let _installed_image = fixed_root()?;
    require_no_interaction_service()?;
    let private = private_root::MachinePrivateRoot::prepare()?;
    provision_at(private.path(), &OperatorAccountPlan::new(instance)?)
}
/// The installer runs this after it has irrevocably revoked and removed
/// receipt-owned services and cleared references to the operator SID.
pub fn retire_installed_operator() -> Result<bool, IdentityDenied> {
    let _installed_image = fixed_root()?;
    require_no_interaction_service()?;
    let Some(private) = private_root::MachinePrivateRoot::existing()? else {
        return Ok(false);
    };
    let Some(plan) = plan_from_owned_record(private.path())? else {
        return Ok(false);
    };
    retire_at(private.path(), &plan)
}

#[cfg(test)]
mod native_operator_acceptance {
    use super::*;
    fn fixture() -> (tempfile::TempDir, PathBuf, OperatorAccountPlan) {
        let dir = tempfile::Builder::new()
            .prefix("RDC operator native ")
            .tempdir()
            .unwrap();
        let root = dir.path().join("protected");
        enrollment::new_dir(&root).unwrap();
        let plan = OperatorAccountPlan::new(&random_instance().unwrap()).unwrap();
        (dir, root, plan)
    }
    #[test]
    #[ignore = "real local SAM and LSA; disposable protected standard account, auto-retired"]
    fn real_owned_operator_provision_reentry_and_clean_retirement() {
        let (_dir, root, plan) = fixture();
        let result = (|| {
            let sid = provision_at(&root, &plan)?;
            if !sid.starts_with("S-1-5-21-") {
                return Err(IdentityDenied);
            }
            let observed = observe_account(&plan)?.ok_or(IdentityDenied)?;
            identity::validate_existing_policy(&observed.sid, &observed.sid)
                .err()
                .ok_or(IdentityDenied)?;
            identity::validate_pre_activation_operator(&observed.sid)?;
            if observed.flags & UF_ACCOUNTDISABLE != 0 {
                return Err(IdentityDenied);
            }
            if !is_standard_users_member(&plan)? {
                return Err(IdentityDenied);
            }
            if provision_at(&root, &plan)? != sid {
                return Err(IdentityDenied);
            }
            Ok::<(), IdentityDenied>(())
        })();
        let cleaned = retire_at(&root, &plan);
        assert!(
            cleaned.unwrap(),
            "native SAM/LSA owned retirement incomplete"
        );
        result.unwrap();
        assert!(observe_account(&plan).unwrap().is_none());
        assert!(!retire_at(&root, &plan).unwrap());
        println!("WINDOWS_NATIVE_OPERATOR_ACCOUNT_CREATE_REENTER_RETIRE_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "real local SAM and LSA interruption recovery; disposable account and secret"]
    fn real_native_operator_resumes_disabled_precommit_account_and_retires() {
        let (_dir, root, plan) = fixture();
        let mut password = OperatorSecret::generate().unwrap();
        let receipt = AccountReceipt::intent(&plan, &password);
        save_record(&root, ACCOUNT_RECEIPT_PENDING, &receipt).unwrap();
        let vault = LocalOperatorVault::open_protected().unwrap();
        vault.store_new(&plan.key, &mut password).unwrap();
        create_disabled_account(&plan, &receipt, &password).unwrap();
        assert!(observe_account(&plan).unwrap().unwrap().flags & UF_ACCOUNTDISABLE != 0);
        drop(vault);
        drop(password);
        let result = (|| {
            let sid = provision_at(&root, &plan)?;
            if sid != sid_string(&observe_account(&plan)?.ok_or(IdentityDenied)?.sid)? {
                return Err(IdentityDenied);
            }
            if observe_account(&plan)?.ok_or(IdentityDenied)?.flags & UF_ACCOUNTDISABLE != 0 {
                return Err(IdentityDenied);
            }
            Ok::<(), IdentityDenied>(())
        })();
        assert!(retire_at(&root, &plan).unwrap());
        result.unwrap();
        assert!(observe_account(&plan).unwrap().is_none());
        println!("WINDOWS_NATIVE_OPERATOR_INTERRUPTED_PRECOMMIT_RECOVERY_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "real SAM and LSA recovery of committed SID receipt before account enabled"]
    fn real_native_operator_resumes_disabled_committed_account_and_retires() {
        let (_dir, root, plan) = fixture();
        let mut password = OperatorSecret::generate().unwrap();
        let pending = AccountReceipt::intent(&plan, &password);
        save_record(&root, ACCOUNT_RECEIPT_PENDING, &pending).unwrap();
        let vault = LocalOperatorVault::open_protected().unwrap();
        vault.store_new(&plan.key, &mut password).unwrap();
        create_disabled_account(&plan, &pending, &password).unwrap();
        let account = observe_account(&plan).unwrap().unwrap();
        join_standard_users(&account).unwrap();
        let bound = pending
            .with_sid(&sid_string(&account.sid).unwrap())
            .unwrap();
        save_record(&root, ACCOUNT_RECEIPT_FINAL, &bound).unwrap();
        drop(vault);
        drop(password);
        let result = (|| {
            let sid = provision_at(&root, &plan)?;
            let observed = observe_account(&plan)?.ok_or(IdentityDenied)?;
            if observed.flags & UF_ACCOUNTDISABLE != 0 || sid_string(&observed.sid)? != sid {
                return Err(IdentityDenied);
            }
            Ok::<(), IdentityDenied>(())
        })();
        assert!(
            retire_at(&root, &plan).unwrap(),
            "owner-linked cleanup failed"
        );
        assert!(observe_account(&plan).unwrap().is_none());
        result.unwrap();
        println!("WINDOWS_NATIVE_OPERATOR_POSTCOMMIT_RECOVERY_PASS_NONRELEASE");
    }

    // Explicit recovery for an interrupted, prior disposable local test run.
    // Refuses any account not cryptographically tied to its protected LSA
    // value, disabled, unprivileged and without a Windows profile.
    #[test]
    #[ignore = "real native SAM foreign account collision; disposable account and no secret"]
    fn real_native_operator_refuses_same_name_foreign_account_without_receipt() {
        let (_dir, root, plan) = fixture();
        let secret = OperatorSecret::generate().unwrap();
        let foreign = AccountReceipt::intent(&plan, &secret);
        create_disabled_account(&plan, &foreign, &secret).unwrap();
        let observed = observe_account(&plan).unwrap().unwrap();
        let sid = sid_string(&observed.sid).unwrap();
        let result = provision_at(&root, &plan);
        assert!(result.is_err(), "foreign same-name account was adopted");
        let after = observe_account(&plan).unwrap().unwrap();
        assert_eq!(after.sid, observed.sid);
        assert_eq!(after.comment, observed.comment);
        assert!(after.flags & UF_ACCOUNTDISABLE != 0);
        assert!(!profile_exists(&sid).unwrap());
        assert_eq!(
            unsafe { NetUserDel(ptr::null(), w(plan.name()).as_ptr()) },
            0
        );
        assert!(observe_account(&plan).unwrap().is_none());
        println!("WINDOWS_NATIVE_OPERATOR_FOREIGN_ACCOUNT_REFUSAL_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "read-only diagnosis of the exact disposable local SAM test user"]
    fn diagnose_disposable_test_user_shape() {
        let instance = std::env::var("RDC_TEST_RECOVER_OPERATOR_INSTANCE").unwrap();
        let plan = OperatorAccountPlan::new(&instance).unwrap();
        let mut raw = ptr::null_mut();
        let status = unsafe { NetUserGetInfo(ptr::null(), w(plan.name()).as_ptr(), 4, &mut raw) };
        let owner = NetOwned(raw);
        assert_eq!(status, 0);
        assert!(!owner.0.is_null());
        let info = owner.0.cast::<USER_INFO_4>();
        let sid = unsafe { (*info).usri4_user_sid };
        println!(
            "SAM_DIAG_SID_VALID={}",
            !sid.is_null() && unsafe { IsValidSid(sid) } != 0
        );
        if !sid.is_null() {
            println!("SAM_DIAG_SID_SIZE={}", unsafe { GetLengthSid(sid) });
        }
        println!("SAM_DIAG_PRIV={}", unsafe { (*info).usri4_priv });
        println!(
            "SAM_DIAG_COMMENT_PTR_NON_NULL={}",
            !unsafe { (*info).usri4_comment }.is_null()
        );
        println!(
            "SAM_DIAG_USER_COMMENT_PTR_NON_NULL={}",
            !unsafe { (*info).usri4_usr_comment }.is_null()
        );
        println!(
            "SAM_DIAG_NORMAL_ACCOUNT={}",
            unsafe { (*info).usri4_flags } & UF_NORMAL_ACCOUNT != 0
        );
    }

    #[test]
    #[ignore = "admin-only recovery of the one explicitly named failed disposable test fixture"]
    fn recover_failed_disposable_test_account_only() {
        let instance = std::env::var("RDC_TEST_RECOVER_OPERATOR_INSTANCE")
            .expect("explicit disposable fixture instance required");
        let plan = OperatorAccountPlan::new(&instance).unwrap();
        require_no_interaction_service().unwrap();
        let vault = LocalOperatorVault::open_protected().unwrap();
        let secret = vault
            .load(&plan.key)
            .unwrap()
            .expect("pinned LSA proof required");
        let account = observe_account(&plan)
            .unwrap()
            .expect("fixture SAM account required");
        assert_eq!(account.comment, plan.comment(&secret.digest_for(&instance)));
        assert!(account.flags & UF_ACCOUNTDISABLE != 0);
        assert!(account.flags & UF_NORMAL_ACCOUNT != 0);
        identity::validate_pre_activation_operator(&account.sid).unwrap();
        assert!(!is_standard_users_member(&plan).unwrap());
        let sid = sid_string(&account.sid).unwrap();
        assert!(!profile_exists(&sid).unwrap());
        assert_eq!(
            unsafe { NetUserDel(ptr::null(), w(plan.name()).as_ptr()) },
            0
        );
        assert!(observe_account(&plan).unwrap().is_none());
        assert!(vault.erase_if_matching(&plan.key, &secret).unwrap());
        assert!(vault.load(&plan.key).unwrap().is_none());
        println!("WINDOWS_EXACT_DISPOSABLE_SAM_LSA_RECOVERY_CLEAN_PASS_NONRELEASE");
    }
}
