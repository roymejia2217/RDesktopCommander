//! Windows LSA local-private secret storage, pinned to an installation nonce.
//! Does not create accounts, guess other apps' keys or consume request-supplied paths.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    ptr,
    sync::atomic::{compiler_fence, Ordering},
};
use windows_sys::Win32::{
    Foundation::STATUS_OBJECT_NAME_NOT_FOUND,
    Security::Authentication::Identity::{
        LsaClose, LsaFreeMemory, LsaOpenPolicy, LsaRetrievePrivateData, LsaStorePrivateData,
        LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, POLICY_CREATE_SECRET,
        POLICY_GET_PRIVATE_INFORMATION,
    },
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorSecretKey(String);
impl OperatorSecretKey {
    pub fn from_instance(instance: &str) -> Result<Self, IdentityDenied> {
        if !valid_instance(instance) || instance.bytes().all(|b| b == b'0') {
            return Err(IdentityDenied);
        }
        Ok(Self(format!(
            "L$RDesktopCommander-InteractionOp-{instance}"
        )))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsClientSecretKey(String);
impl TlsClientSecretKey {
    pub fn from_instance(instance: &str) -> Result<Self, IdentityDenied> {
        OperatorSecretKey::from_instance(instance)?;
        Ok(Self(format!(
            "L$RDesktopCommander-InteractionClientKey-{instance}"
        )))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Native LSA-bound client-key PEM. The Unicode private value is zeroized on
/// every owned release and validated as a supported PKCS#8 signing key.
pub struct TlsClientSecret(Zeroizing<Vec<u16>>);
impl TlsClientSecret {
    pub fn from_pem(pem: &str) -> Result<Self, IdentityDenied> {
        if !(128..=4096).contains(&pem.len())
            || !pem.starts_with("-----BEGIN PRIVATE KEY-----")
            || !pem.trim_end().ends_with("-----END PRIVATE KEY-----")
            || !pem
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\n' || b == b'\r')
            || rcgen::KeyPair::from_pem(pem).is_err()
        {
            return Err(IdentityDenied);
        }
        Ok(Self(Zeroizing::new(pem.encode_utf16().collect())))
    }
    fn from_native_wide(wide: &[u16]) -> Result<Self, IdentityDenied> {
        if !(128..=4096).contains(&wide.len()) {
            return Err(IdentityDenied);
        }
        let text = Zeroizing::new(String::from_utf16(wide).map_err(|_| IdentityDenied)?);
        Self::from_pem(&text)
    }
    pub fn to_pem(&self) -> Result<Zeroizing<String>, IdentityDenied> {
        String::from_utf16(&self.0)
            .map(Zeroizing::new)
            .map_err(|_| IdentityDenied)
    }
    pub fn matches(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        let mut different = 0u16;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            different |= a ^ b;
        }
        different == 0
    }
}

pub struct OperatorSecret(Vec<u16>);
impl OperatorSecret {
    pub fn from_ascii(bytes: &[u8]) -> Result<Self, IdentityDenied> {
        if !(32..=128).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_graphic) {
            return Err(IdentityDenied);
        }
        Ok(Self(bytes.iter().map(|b| u16::from(*b)).collect()))
    }
    fn from_wide(bytes: &[u16]) -> Result<Self, IdentityDenied> {
        if !(32..=128).contains(&bytes.len()) || !bytes.iter().all(|&u| (33..=126).contains(&u)) {
            return Err(IdentityDenied);
        }
        Ok(Self(bytes.to_vec()))
    }
    pub fn matches(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        let mut difference = 0u16;
        for (a, b) in self.0.iter().zip(&other.0) {
            difference |= a ^ b;
        }
        difference == 0
    }
    pub(crate) fn digest_for(&self, instance: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(b"RDesktopCommander operator ownership v1");
        hash.update(instance.as_bytes());
        for unit in &self.0 {
            hash.update(unit.to_le_bytes());
        }
        hash.finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
    pub(crate) fn generate() -> Result<Self, IdentityDenied> {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let mut entropy = [0u8; 32];
        let result = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                entropy.as_mut_ptr(),
                entropy.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if result != 0 {
            entropy.fill(0);
            return Err(IdentityDenied);
        }
        let mut bytes = [0u8; 69];
        let alphabet = b"0123456789abcdef";
        for (index, byte) in entropy.iter().enumerate() {
            bytes[index * 2] = alphabet[usize::from(byte >> 4)];
            bytes[index * 2 + 1] = alphabet[usize::from(byte & 15)];
        }
        bytes[64..].copy_from_slice(b"Aa1!Z");
        let secret = Self::from_ascii(&bytes);
        for b in &mut entropy {
            unsafe { ptr::write_volatile(b, 0) };
        }
        for b in &mut bytes {
            unsafe { ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
        secret
    }
    pub(crate) fn with_nul_terminated<R>(&self, use_password: impl FnOnce(*mut u16) -> R) -> R {
        struct TemporaryWide(Vec<u16>);
        impl Drop for TemporaryWide {
            fn drop(&mut self) {
                for unit in &mut self.0 {
                    unsafe { ptr::write_volatile(unit, 0) };
                }
                compiler_fence(Ordering::SeqCst);
            }
        }
        let mut wide = TemporaryWide(self.0.clone());
        wide.0.push(0);
        use_password(wide.0.as_mut_ptr())
    }
}
impl Drop for OperatorSecret {
    fn drop(&mut self) {
        for unit in &mut self.0 {
            unsafe { ptr::write_volatile(unit, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

struct Policy(LSA_HANDLE);
impl Policy {
    fn open() -> Result<Self, IdentityDenied> {
        let attributes = LSA_OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        let mut handle = 0;
        let access = (POLICY_CREATE_SECRET | POLICY_GET_PRIVATE_INFORMATION) as u32;
        if unsafe { LsaOpenPolicy(ptr::null(), &attributes, access, &mut handle) } != 0
            || handle == 0
        {
            return Err(IdentityDenied);
        }
        Ok(Self(handle))
    }
}
impl Drop for Policy {
    fn drop(&mut self) {
        unsafe { LsaClose(self.0) };
    }
}

fn counted(units: &mut [u16]) -> Result<LSA_UNICODE_STRING, IdentityDenied> {
    let count = units.len().checked_mul(2).ok_or(IdentityDenied)?;
    let length = u16::try_from(count).map_err(|_| IdentityDenied)?;
    Ok(LSA_UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    })
}
fn checked_native_units(
    length: u16,
    capacity: u16,
    has_buffer: bool,
    max_bytes: u16,
) -> Result<usize, IdentityDenied> {
    if length == 0
        || !length.is_multiple_of(2)
        || length > max_bytes
        || capacity < length
        || !has_buffer
    {
        return Err(IdentityDenied);
    }
    Ok(usize::from(length / 2))
}

/// Owns only allocations issued by a *successful* LsaRetrievePrivateData
/// call. A NonNull handle prevents constructing references from an unchecked
/// optional FFI output; the OS buffer is copied into zeroizing Rust memory.
struct NativeSecret(ptr::NonNull<LSA_UNICODE_STRING>);
impl NativeSecret {
    fn retrieve(policy: &Policy, key: &str) -> Result<Option<Self>, IdentityDenied> {
        let mut name: Vec<u16> = key.encode_utf16().collect();
        let descriptor = counted(&mut name)?;
        let mut raw = ptr::null_mut();
        let status = unsafe { LsaRetrievePrivateData(policy.0, &descriptor, &mut raw) };
        if status == STATUS_OBJECT_NAME_NOT_FOUND {
            return if raw.is_null() {
                Ok(None)
            } else {
                Err(IdentityDenied)
            };
        }
        if status != 0 {
            // An unsuccessful FFI call has not transferred ownership of an
            // output allocation. Never dereference or free that output.
            return Err(IdentityDenied);
        }
        let valid = ptr::NonNull::new(raw).ok_or(IdentityDenied)?;
        Ok(Some(Self(valid)))
    }
    fn copy_units(&self, max_bytes: u16) -> Result<Zeroizing<Vec<u16>>, IdentityDenied> {
        // SAFETY: the only constructor requires STATUS_SUCCESS from LSA.
        // The returned, retained allocation contains a native header.
        // read_unaligned avoids forming an & reference to foreign storage.
        let header = unsafe { self.0.as_ptr().read_unaligned() };
        let count = checked_native_units(
            header.Length,
            header.MaximumLength,
            !header.Buffer.is_null(),
            max_bytes,
        )?;
        // SAFETY: LSA owns this initialized native string for the duration of
        // our retained allocation; bounds are verified before copying.
        let copied = unsafe { std::slice::from_raw_parts(header.Buffer, count) }.to_vec();
        Ok(Zeroizing::new(copied))
    }
}
impl Drop for NativeSecret {
    fn drop(&mut self) {
        // SAFETY: only successful LSA-allocated objects enter this owner.
        let header = unsafe { self.0.as_ptr().read_unaligned() };
        if let Ok(count) = checked_native_units(
            header.Length,
            header.MaximumLength,
            !header.Buffer.is_null(),
            8192,
        ) {
            for index in 0..count {
                // Write-volatile is required for memory allocated by LSA:
                // clearing Rust copies alone cannot scrub the native buffer.
                unsafe { ptr::write_volatile(header.Buffer.add(index), 0) };
            }
            compiler_fence(Ordering::SeqCst);
        }
        unsafe { LsaFreeMemory(self.0.as_ptr().cast()) };
    }
}

pub struct LocalOperatorVault {
    _commission: Option<CommissionLock>,
    policy: Policy,
}
impl LocalOperatorVault {
    /// The local administrative registrar must be the installed, protected
    /// binary. No caller-controlled path or secret name enters this opening.
    pub fn open_installed() -> Result<Self, IdentityDenied> {
        let root = fixed_root()?;
        if !root
            .join("interaction-commission/RDesktopCommander.InteractionCommission.exe")
            .is_file()
        {
            return Err(IdentityDenied);
        }
        Self::open_protected()
    }
    pub(super) fn open_protected() -> Result<Self, IdentityDenied> {
        let guard = CommissionLock::acquire()?;
        let policy = Policy::open()?;
        Ok(Self {
            _commission: Some(guard),
            policy,
        })
    }
    /// Use only while the caller retains the exact protected native mutex.
    /// The proof is the borrowed CommissionLock, not a caller-supplied flag.
    pub(super) fn under_existing_guard(_guard: &CommissionLock) -> Result<Self, IdentityDenied> {
        Ok(Self {
            _commission: None,
            policy: Policy::open()?,
        })
    }
    pub fn load_tls_client(
        &self,
        key: &TlsClientSecretKey,
    ) -> Result<Option<TlsClientSecret>, IdentityDenied> {
        let Some(native) = NativeSecret::retrieve(&self.policy, key.as_str())? else {
            return Ok(None);
        };
        let units = native.copy_units(8192)?;
        TlsClientSecret::from_native_wide(&units).map(Some)
    }
    pub fn store_tls_client_new(
        &self,
        key: &TlsClientSecretKey,
        secret: &mut TlsClientSecret,
    ) -> Result<(), IdentityDenied> {
        if self.load_tls_client(key)?.is_some() {
            return Err(IdentityDenied);
        }
        let mut name: Vec<u16> = key.as_str().encode_utf16().collect();
        let descriptor = counted(&mut name)?;
        let data = counted(&mut secret.0)?;
        if unsafe { LsaStorePrivateData(self.policy.0, &descriptor, &data) } != 0 {
            return Err(IdentityDenied);
        }
        if !self
            .load_tls_client(key)?
            .is_some_and(|actual| actual.matches(secret))
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }
    pub fn erase_tls_client_if_matching(
        &self,
        key: &TlsClientSecretKey,
        proof: &TlsClientSecret,
    ) -> Result<bool, IdentityDenied> {
        let Some(actual) = self.load_tls_client(key)? else {
            return Ok(false);
        };
        if !actual.matches(proof) {
            return Err(IdentityDenied);
        }
        let mut name: Vec<u16> = key.as_str().encode_utf16().collect();
        let descriptor = counted(&mut name)?;
        if unsafe { LsaStorePrivateData(self.policy.0, &descriptor, ptr::null()) } != 0 {
            return Err(IdentityDenied);
        }
        if self.load_tls_client(key)?.is_some() {
            return Err(IdentityDenied);
        }
        Ok(true)
    }

    pub fn load(&self, key: &OperatorSecretKey) -> Result<Option<OperatorSecret>, IdentityDenied> {
        let Some(native) = NativeSecret::retrieve(&self.policy, key.as_str())? else {
            return Ok(None);
        };
        let units = native.copy_units(256)?;
        OperatorSecret::from_wide(&units).map(Some)
    }
    pub fn store_new(
        &self,
        key: &OperatorSecretKey,
        secret: &mut OperatorSecret,
    ) -> Result<(), IdentityDenied> {
        if self.load(key)?.is_some() {
            return Err(IdentityDenied);
        }
        let mut name: Vec<u16> = key.as_str().encode_utf16().collect();
        let name_descriptor = counted(&mut name)?;
        let data = counted(&mut secret.0)?;
        if unsafe { LsaStorePrivateData(self.policy.0, &name_descriptor, &data) } != 0 {
            return Err(IdentityDenied);
        }
        if !self.load(key)?.is_some_and(|actual| actual.matches(secret)) {
            return Err(IdentityDenied);
        }
        Ok(())
    }
    /// Removal requires the actual issued secret retained in an owner-verified
    /// receipt workflow. Never erase a key based on a username/name match.
    pub fn erase_if_matching(
        &self,
        key: &OperatorSecretKey,
        proof: &OperatorSecret,
    ) -> Result<bool, IdentityDenied> {
        let Some(actual) = self.load(key)? else {
            return Ok(false);
        };
        if !actual.matches(proof) {
            return Err(IdentityDenied);
        }
        let mut name: Vec<u16> = key.as_str().encode_utf16().collect();
        let name_descriptor = counted(&mut name)?;
        if unsafe { LsaStorePrivateData(self.policy.0, &name_descriptor, ptr::null()) } != 0 {
            return Err(IdentityDenied);
        }
        if self.load(key)?.is_some() {
            return Err(IdentityDenied);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locally_issued_client_key_has_distinct_lsa_namespace_and_a_valid_private_key() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let bundle = super::super::local_pki::LocalTlsBundle::issue(nonce).unwrap();
        let key = TlsClientSecretKey::from_instance(nonce).unwrap();
        assert_ne!(
            key.as_str(),
            OperatorSecretKey::from_instance(nonce).unwrap().as_str()
        );
        let private = TlsClientSecret::from_pem(bundle.host_key_pem()).unwrap();
        assert!(private.matches(&TlsClientSecret::from_pem(bundle.host_key_pem()).unwrap()));
        assert!(TlsClientSecret::from_pem("-----BEGIN PRIVATE KEY-----").is_err());
        assert!(TlsClientSecretKey::from_instance("admin").is_err());
    }
    #[test]
    fn native_lsa_header_is_bounded_before_any_secret_pointer_access() {
        assert_eq!(checked_native_units(64, 64, true, 256).unwrap(), 32);
        assert_eq!(checked_native_units(8192, 8192, true, 8192).unwrap(), 4096);
        for (size, capacity, has_pointer, max) in [
            (0, 0, true, 256),
            (63, 63, true, 256),
            (258, 258, true, 256),
            (64, 63, true, 256),
            (64, 64, false, 256),
            (8194, 8194, true, 8192),
        ] {
            assert!(checked_native_units(size, capacity, has_pointer, max).is_err());
        }
    }
    #[test]
    fn product_lsa_key_is_exactly_scoped_to_an_installation() {
        let key = OperatorSecretKey::from_instance("0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(
            key.as_str(),
            "L$RDesktopCommander-InteractionOp-0123456789abcdef0123456789abcdef"
        );
        assert!(OperatorSecretKey::from_instance("0123456789ABCDEF0123456789abcdef").is_err());
        assert!(OperatorSecretKey::from_instance("0123456789abcdef0123456789abcde").is_err());
        assert!(OperatorSecretKey::from_instance("../0123456789abcdef0123456789abcdef").is_err());
        assert!(OperatorSecretKey::from_instance("00000000000000000000000000000000").is_err());
    }
    #[test]
    fn operator_secret_requires_bounded_ascii_material() {
        assert!(OperatorSecret::from_ascii(b"short").is_err());
        assert!(OperatorSecret::from_ascii(&[b'X'; 129]).is_err());
        assert!(OperatorSecret::from_ascii(&[0; 42]).is_err());
        assert!(OperatorSecret::from_ascii(&[b'X'; 44]).is_ok());
        assert!(OperatorSecret::from_ascii(&[b'X'; 44])
            .unwrap()
            .matches(&OperatorSecret::from_ascii(&[b'X'; 44]).unwrap()));
        assert!(!OperatorSecret::from_ascii(&[b'Y'; 44])
            .unwrap()
            .matches(&OperatorSecret::from_ascii(&[b'X'; 44]).unwrap()));
    }
}

// Isolated, explicitly enabled OS acceptance: never an application startup path.
#[cfg(test)]
mod real_acceptance_tests {
    use super::*;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };

    struct Cleanup<'a> {
        vault: &'a LocalOperatorVault,
        key: OperatorSecretKey,
        proof: &'a OperatorSecret,
        armed: bool,
    }
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            if self.armed && self.vault.erase_if_matching(&self.key, self.proof).is_err() {
                eprintln!("E_LOCAL_LSA_TEST_SECRET_CLEANUP_UNVERIFIED");
            }
        }
    }
    #[test]
    #[ignore = "disposable real LSA client-key certificate custody; requires local admin"]
    fn real_lsa_client_tls_key_is_independent_reusable_and_exactly_retired() {
        let nonce = random_instance().unwrap();
        let key = TlsClientSecretKey::from_instance(&nonce).unwrap();
        let issued = super::super::local_pki::LocalTlsBundle::issue(&nonce).unwrap();
        let other = super::super::local_pki::LocalTlsBundle::issue(&nonce).unwrap();
        let mut value = TlsClientSecret::from_pem(issued.host_key_pem()).unwrap();
        let mut wrong = TlsClientSecret::from_pem(other.host_key_pem()).unwrap();
        struct Cleanup<'a> {
            vault: &'a LocalOperatorVault,
            key: TlsClientSecretKey,
            proof: &'a TlsClientSecret,
            armed: bool,
        }
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                if self.armed
                    && self
                        .vault
                        .erase_tls_client_if_matching(&self.key, self.proof)
                        .is_err()
                {
                    eprintln!("E_TEST_LSA_TLS_CLIENT_KEY_CLEANUP_INCOMPLETE");
                }
            }
        }
        let vault = LocalOperatorVault::open_protected().unwrap();
        assert!(vault.load_tls_client(&key).unwrap().is_none());
        vault.store_tls_client_new(&key, &mut value).unwrap();
        let mut cleanup = Cleanup {
            vault: &vault,
            key,
            proof: &value,
            armed: true,
        };
        assert!(vault
            .load_tls_client(&cleanup.key)
            .unwrap()
            .unwrap()
            .matches(&value));
        assert!(vault
            .store_tls_client_new(&cleanup.key, &mut wrong)
            .is_err());
        assert!(vault
            .erase_tls_client_if_matching(&cleanup.key, &wrong)
            .is_err());
        assert!(vault
            .load_tls_client(&cleanup.key)
            .unwrap()
            .unwrap()
            .matches(&value));
        assert!(vault
            .erase_tls_client_if_matching(&cleanup.key, &value)
            .unwrap());
        assert!(vault.load_tls_client(&cleanup.key).unwrap().is_none());
        cleanup.armed = false;
        println!("WINDOWS_LOCAL_LSA_TLS_CLIENT_KEY_LIFECYCLE_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "requires explicit disposable local-admin LSA acceptance"]
    fn real_windows_lsa_secret_roundtrip_collision_denial_and_removal() {
        let mut entropy = [0u8; 16];
        assert_eq!(
            unsafe {
                BCryptGenRandom(
                    ptr::null_mut(),
                    entropy.as_mut_ptr(),
                    entropy.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            },
            0,
        );
        let nonce = entropy
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        entropy.fill(0);
        let key = OperatorSecretKey::from_instance(&nonce).unwrap();
        let vault = LocalOperatorVault::open_protected().unwrap();
        assert!(vault.load(&key).unwrap().is_none());
        let mut value = OperatorSecret::from_ascii(&[b'X'; 44]).unwrap();
        let cleanup_proof = OperatorSecret::from_ascii(&[b'X'; 44]).unwrap();
        let mut cleanup = Cleanup {
            vault: &vault,
            key,
            proof: &cleanup_proof,
            armed: true,
        };
        vault.store_new(&cleanup.key, &mut value).unwrap();
        assert!(vault.load(&cleanup.key).unwrap().unwrap().matches(&value));
        let mut wrong = OperatorSecret::from_ascii(&[b'Y'; 44]).unwrap();
        assert!(vault.store_new(&cleanup.key, &mut wrong).is_err());
        assert!(vault.erase_if_matching(&cleanup.key, &wrong).is_err());
        assert!(vault.load(&cleanup.key).unwrap().unwrap().matches(&value));
        assert!(vault.erase_if_matching(&cleanup.key, &value).unwrap());
        assert!(vault.load(&cleanup.key).unwrap().is_none());
        cleanup.armed = false;
        println!("WINDOWS_LOCAL_LSA_SECRET_ROUNDTRIP_COLLISION_AND_REMOVAL_PASS_NONRELEASE");
    }
}
