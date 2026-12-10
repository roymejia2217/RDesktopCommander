//! Per-installation ephemeral CA and role-separated localhost TLS credentials.
//! No fixed private keys, external scripts or machine-wide certificate trust.
use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

/// Locally pinned transport credentials. The CA signing key exists only during
/// this call; only the CA public certificate and non-issuer role keys are saved.
/// The resulting private strings zero their buffers when the bundle is dropped.
pub struct LocalTlsBundle {
    #[cfg(test)]
    ca_der: Vec<u8>,
    #[cfg(test)]
    server_der: Vec<u8>,
    #[cfg(test)]
    host_der: Vec<u8>,
    ca: String,
    server: String,
    server_key: Zeroizing<String>,
    host: String,
    host_key: Zeroizing<String>,
    port: String,
}
impl LocalTlsBundle {
    pub fn issue(instance: &str) -> Result<Self, IdentityDenied> {
        credential_vault::OperatorSecretKey::from_instance(instance)?;
        let now = OffsetDateTime::now_utc();
        let earliest = now - Duration::minutes(5);
        let mut ca_params =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| IdentityDenied)?;
        let mut ca_name = DistinguishedName::new();
        ca_name.push(DnType::CommonName, format!("RDC Local Issuer {instance}"));
        ca_params.distinguished_name = ca_name;
        ca_params.not_before = earliest;
        ca_params.not_after = now + Duration::days(365);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| IdentityDenied)?;
        let ca_certificate = ca_params.self_signed(&ca_key).map_err(|_| IdentityDenied)?;
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let mut server_params = CertificateParams::new(vec![
            "localhost".to_owned(),
            Ipv4Addr::LOCALHOST.to_string(),
        ])
        .map_err(|_| IdentityDenied)?;
        let mut server_name = DistinguishedName::new();
        server_name.push(
            DnType::CommonName,
            "RDesktopCommander local interaction host",
        );
        server_params.distinguished_name = server_name;
        server_params.not_before = earliest;
        server_params.not_after = now + Duration::days(90);
        server_params.is_ca = IsCa::NoCa;
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| IdentityDenied)?;
        let server_certificate = server_params
            .signed_by(&server_key, &issuer)
            .map_err(|_| IdentityDenied)?;

        let mut host_params =
            CertificateParams::new(vec![format!("rdc-client-{instance}.localhost")])
                .map_err(|_| IdentityDenied)?;
        let mut host_name = DistinguishedName::new();
        host_name.push(DnType::CommonName, "RDesktopCommander local mTLS client");
        host_params.distinguished_name = host_name;
        host_params.not_before = earliest;
        host_params.not_after = now + Duration::days(90);
        host_params.is_ca = IsCa::NoCa;
        host_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        host_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let host_key =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| IdentityDenied)?;
        let host_certificate = host_params
            .signed_by(&host_key, &issuer)
            .map_err(|_| IdentityDenied)?;

        // Ask Windows for a currently free local port; actual startup still
        // enforces an exclusive loopback bind and fails on a later collision.
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| IdentityDenied)?;
        let port = listener.local_addr().map_err(|_| IdentityDenied)?.port();
        if port < 1024 {
            return Err(IdentityDenied);
        }
        drop(listener);
        Ok(Self {
            #[cfg(test)]
            ca_der: ca_certificate.der().to_vec(),
            #[cfg(test)]
            server_der: server_certificate.der().to_vec(),
            #[cfg(test)]
            host_der: host_certificate.der().to_vec(),
            ca: ca_certificate.pem(),
            server: server_certificate.pem(),
            server_key: Zeroizing::new(server_key.serialize_pem()),
            host: host_certificate.pem(),
            host_key: Zeroizing::new(host_key.serialize_pem()),
            port: port.to_string(),
        })
    }

    #[cfg(test)]
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }
    #[cfg(test)]
    pub fn server_der(&self) -> &[u8] {
        &self.server_der
    }
    #[cfg(test)]
    pub fn host_der(&self) -> &[u8] {
        &self.host_der
    }
    pub fn ca_pem(&self) -> &str {
        &self.ca
    }
    pub fn server_pem(&self) -> &str {
        &self.server
    }
    pub fn server_key_pem(&self) -> &str {
        &self.server_key
    }
    pub fn host_pem(&self) -> &str {
        &self.host
    }
    pub fn host_key_pem(&self) -> &str {
        &self.host_key
    }
    pub fn port(&self) -> &str {
        &self.port
    }
    pub fn exported_host_files(&self) -> [(&'static str, &str); 5] {
        [
            ("ca.pem", self.ca_pem()),
            ("server.pem", self.server_pem()),
            ("server.key", self.server_key_pem()),
            ("host.pem", self.host_pem()),
            ("port.txt", self.port()),
        ]
    }
}

/// Stage the complete local issuer output using the same pinned,
/// administrator-only NTFS contract as independently issued material.
/// The caller must retain the native commissioning mutex throughout.
fn stage_local_bundle_at(
    root: &Path,
    bundle: &LocalTlsBundle,
    _commission: &CommissionLock,
) -> Result<(), IdentityDenied> {
    let host = root.join("interaction-host");
    enrollment::absent(&host.join("pki"))?;
    enrollment::absent(&host.join("pki.pending"))?;
    enrollment::prepare_inbox_at(root)?;
    let inbox = root.join("interaction-commission/enrollment-inbox");
    let _inbox = enrollment::admin_pin(&inbox, true)?;
    for (name, data) in bundle.exported_host_files() {
        if data.is_empty() || data.len() > if name == "port.txt" { 5 } else { 65536 } {
            return Err(IdentityDenied);
        }
        enrollment::new_file(&inbox.join(name), data.as_bytes())?;
    }
    let mut observed = Vec::new();
    for entry in fs::read_dir(&inbox).map_err(|_| IdentityDenied)? {
        let entry = entry.map_err(|_| IdentityDenied)?;
        observed.push(entry.file_name());
    }
    if observed.len() != 5 {
        return Err(IdentityDenied);
    }
    for (name, data) in bundle.exported_host_files() {
        let mut pinned = enrollment::admin_pin(&inbox.join(name), false)?;
        let mut copied = Vec::new();
        (&mut pinned)
            .take(65537)
            .read_to_end(&mut copied)
            .map_err(|_| IdentityDenied)?;
        if copied != data.as_bytes() {
            return Err(IdentityDenied);
        }
    }
    Ok(())
}

const LOCAL_PKI_PENDING: &str = "interaction-local-pki.pending";
const LOCAL_PKI_RECEIPT: &str = "interaction-local-pki.receipt";

/// Durable, private-to-the-machine ownership witness. Hashes are
/// fingerprints of freshly issued high-entropy material, never secrets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalTlsReceipt {
    version: u8,
    instance: String,
    ca_sha256: String,
    server_sha256: String,
    server_key_sha256: String,
    host_sha256: String,
    client_key_sha256: String,
    port: u16,
}
impl LocalTlsReceipt {
    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    fn issue(instance: &str, bundle: &LocalTlsBundle) -> Result<Self, IdentityDenied> {
        credential_vault::OperatorSecretKey::from_instance(instance)?;
        let port = bundle.port().parse::<u16>().map_err(|_| IdentityDenied)?;
        if port < 1024 {
            return Err(IdentityDenied);
        }
        Ok(Self {
            version: 1,
            instance: instance.to_owned(),
            ca_sha256: Self::digest(bundle.ca_pem().as_bytes()),
            server_sha256: Self::digest(bundle.server_pem().as_bytes()),
            server_key_sha256: Self::digest(bundle.server_key_pem().as_bytes()),
            host_sha256: Self::digest(bundle.host_pem().as_bytes()),
            client_key_sha256: Self::digest(bundle.host_key_pem().as_bytes()),
            port,
        })
    }
    fn encode(&self) -> Result<Vec<u8>, IdentityDenied> {
        serde_json::to_vec(self).map_err(|_| IdentityDenied)
    }
    fn parse(bytes: &[u8], instance: &str) -> Result<Self, IdentityDenied> {
        credential_vault::OperatorSecretKey::from_instance(instance)?;
        if bytes.is_empty() || bytes.len() > 1024 {
            return Err(IdentityDenied);
        }
        let record: Self = serde_json::from_slice(bytes).map_err(|_| IdentityDenied)?;
        if record.version != 1
            || record.instance != instance
            || record.port < 1024
            || [
                &record.ca_sha256,
                &record.server_sha256,
                &record.server_key_sha256,
                &record.host_sha256,
                &record.client_key_sha256,
            ]
            .iter()
            .any(|hex| {
                hex.len() != 64
                    || !hex
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            || record.encode()? != bytes
        {
            return Err(IdentityDenied);
        }
        Ok(record)
    }
}

fn read_receipt_at(private: &Path, name: &str) -> Result<Option<LocalTlsReceipt>, IdentityDenied> {
    let path = private.join(name);
    if enrollment::absent(&path).is_ok() {
        return Ok(None);
    }
    let mut file = enrollment::admin_pin(&path, false)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(1025)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityDenied)?;
    let proposed: LocalTlsReceipt = serde_json::from_slice(&bytes).map_err(|_| IdentityDenied)?;
    LocalTlsReceipt::parse(&bytes, &proposed.instance).map(Some)
}
fn delete_receipt_at(
    private: &Path,
    name: &str,
    expected: &LocalTlsReceipt,
) -> Result<(), IdentityDenied> {
    let record = read_receipt_at(private, name)?.ok_or(IdentityDenied)?;
    if &record != expected {
        return Err(IdentityDenied);
    }
    let file = enrollment::delete_pin(&private.join(name), false)?;
    delete_receipt(file)?;
    enrollment::absent(&private.join(name))
}

fn inspect_issued_files(folder: &Path, record: &LocalTlsReceipt) -> Result<bool, IdentityDenied> {
    if enrollment::absent(folder).is_ok() {
        return Ok(false);
    }
    let _folder = enrollment::admin_pin(folder, true)?;
    let expected: [(&str, &str); 4] = [
        ("ca.pem", &record.ca_sha256),
        ("server.pem", &record.server_sha256),
        ("server.key", &record.server_key_sha256),
        ("host.pem", &record.host_sha256),
    ];
    let mut count = 0usize;
    for entry in fs::read_dir(folder).map_err(|_| IdentityDenied)? {
        let path = entry.map_err(|_| IdentityDenied)?.path();
        count += 1;
        if count > 5 {
            return Err(IdentityDenied);
        }
        let name = path
            .file_name()
            .and_then(|part| part.to_str())
            .ok_or(IdentityDenied)?;
        let hash = if name == "port.txt" {
            None
        } else {
            Some(
                expected
                    .iter()
                    .find(|(n, _)| *n == name)
                    .ok_or(IdentityDenied)?
                    .1,
            )
        };
        let mut file = enrollment::admin_pin(&path, false)?;
        let metadata = file.metadata().map_err(|_| IdentityDenied)?;
        if metadata.len() == 0 || metadata.len() > 65536 {
            return Err(IdentityDenied);
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| IdentityDenied)?;
        if bytes.len() as u64 != metadata.len()
            || hash.is_some_and(|expected| LocalTlsReceipt::digest(&bytes) != expected)
            || (name == "port.txt" && bytes != record.port.to_string().as_bytes())
        {
            return Err(IdentityDenied);
        }
    }
    Ok(true)
}

fn issue_local_tls_at(
    installed: &Path,
    private: &Path,
    instance: &str,
    guard: &CommissionLock,
) -> Result<(), IdentityDenied> {
    let _private_pin = enrollment::admin_pin(private, true)?;
    let key = credential_vault::TlsClientSecretKey::from_instance(instance)?;
    let vault = credential_vault::LocalOperatorVault::under_existing_guard(guard)?;
    if read_receipt_at(private, LOCAL_PKI_PENDING)?.is_some()
        || read_receipt_at(private, LOCAL_PKI_RECEIPT)?.is_some()
        || vault.load_tls_client(&key)?.is_some()
    {
        return Err(IdentityDenied);
    }
    for folder in [
        installed.join("interaction-commission/enrollment-inbox"),
        installed.join("interaction-host/pki"),
        installed.join("interaction-host/pki.pending"),
    ] {
        enrollment::absent(&folder)?;
    }
    let bundle = LocalTlsBundle::issue(instance)?;
    let receipt = LocalTlsReceipt::issue(instance, &bundle)?;
    // The private recovery witness is durable before any key reaches LSA
    // or the host inbox. An interrupted operation can only be retired with
    // exact content fingerprints, never silently overwritten or adopted.
    enrollment::new_file(&private.join(LOCAL_PKI_PENDING), &receipt.encode()?)?;
    let mut client = credential_vault::TlsClientSecret::from_pem(bundle.host_key_pem())?;
    vault.store_tls_client_new(&key, &mut client)?;
    stage_local_bundle_at(installed, &bundle, guard)?;
    enrollment::new_file(&private.join(LOCAL_PKI_RECEIPT), &receipt.encode()?)?;
    delete_receipt_at(private, LOCAL_PKI_PENDING, &receipt)?;
    Ok(())
}

fn retire_local_tls_at(
    installed: &Path,
    private: &Path,
    instance: &str,
    guard: &CommissionLock,
) -> Result<bool, IdentityDenied> {
    let _private_pin = enrollment::admin_pin(private, true)?;
    let pending = read_receipt_at(private, LOCAL_PKI_PENDING)?;
    let finalized = read_receipt_at(private, LOCAL_PKI_RECEIPT)?;
    if pending.as_ref().is_some_and(|p| p.instance != instance)
        || finalized.as_ref().is_some_and(|p| p.instance != instance)
        || matches!((&pending, &finalized), (Some(p), Some(f)) if p != f)
    {
        return Err(IdentityDenied);
    }
    let key = credential_vault::TlsClientSecretKey::from_instance(instance)?;
    let vault = credential_vault::LocalOperatorVault::under_existing_guard(guard)?;
    let Some(record) = finalized.as_ref().or(pending.as_ref()) else {
        if vault.load_tls_client(&key)?.is_some() {
            return Err(IdentityDenied);
        }
        return Ok(false);
    };
    let secret = vault.load_tls_client(&key)?;
    if let Some(ref secret) = secret {
        if LocalTlsReceipt::digest(secret.to_pem()?.as_bytes()) != record.client_key_sha256 {
            return Err(IdentityDenied);
        }
    }
    let host = installed.join("interaction-host");
    let inbox = installed.join("interaction-commission/enrollment-inbox");
    for folder in [host.join("pki"), host.join("pki.pending"), inbox.clone()] {
        inspect_issued_files(&folder, record)?;
    }
    // All material is now bound to one receipt. Only exact previously
    // verified native custody objects can be retired.
    if enrollment::absent(&host.join("pki")).is_err()
        || enrollment::absent(&host.join("pki.pending")).is_err()
    {
        enrollment::discard_owned(&host)?;
    }
    if enrollment::absent(&inbox).is_err() {
        enrollment::discard_inbox_at(installed)?;
    }
    if let Some(ref secret) = secret {
        vault.erase_tls_client_if_matching(&key, secret)?;
    }
    if vault.load_tls_client(&key)?.is_some() {
        return Err(IdentityDenied);
    }
    if finalized.is_some() {
        delete_receipt_at(private, LOCAL_PKI_RECEIPT, record)?;
    }
    if pending.is_some() {
        delete_receipt_at(private, LOCAL_PKI_PENDING, record)?;
    }
    Ok(true)
}

/// Named stages are only numeric, fixed diagnostics for an operator-selected
/// elevated installation. They never contain raw OS/LSA/TLS errors or keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTlsProvisionStage {
    Lock,
    Installation,
    Policy,
    OwnedOperator,
    IssueAndStore,
    Publish,
}
impl LocalTlsProvisionStage {
    pub(super) fn exit_code(self) -> u8 {
        match self {
            Self::Lock => 32,
            Self::Installation => 33,
            Self::Policy => 34,
            Self::OwnedOperator => 35,
            Self::IssueAndStore => 36,
            Self::Publish => 37,
        }
    }
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Lock => "E_INTERACTION_INSTALLER_LOCAL_TLS_LOCK",
            Self::Installation => "E_INTERACTION_INSTALLER_LOCAL_TLS_INSTALLATION",
            Self::Policy => "E_INTERACTION_INSTALLER_LOCAL_TLS_POLICY",
            Self::OwnedOperator => "E_INTERACTION_INSTALLER_LOCAL_TLS_OPERATOR",
            Self::IssueAndStore => "E_INTERACTION_INSTALLER_LOCAL_TLS_ISSUE",
            Self::Publish => "E_INTERACTION_INSTALLER_LOCAL_TLS_PUBLISH",
        }
    }
}
/// Local-first issuance. The issuer is a native part of the installed app;
/// no external OpenSSL, ad-hoc account, tunnel, or imported private CA.
pub fn issue_installed_local_tls(instance: &str) -> Result<(), IdentityDenied> {
    issue_installed_local_tls_detailed(instance).map_err(|_| IdentityDenied)
}
pub(super) fn issue_installed_local_tls_detailed(
    instance: &str,
) -> Result<(), LocalTlsProvisionStage> {
    let mut phase = LocalTlsProvisionStage::Lock;
    let result = (|| -> Result<(), IdentityDenied> {
        let guard = CommissionLock::acquire()?;
        phase = LocalTlsProvisionStage::Installation;
        let root = fixed_root()?;
        let plan = RegistrationPlan::fixed(&root, instance)?;
        let manager = manager()?;
        ensure_absent(&manager, &plan)?;
        enrollment::absent(&root.join(RECEIPT))?;
        phase = LocalTlsProvisionStage::Policy;
        let policy =
            OperatorPolicy::load_at_image(&root.join("RDesktopCommander.InteractionLauncher.exe"))?;
        identity::validate_existing_policy(policy.operator_sid(), policy.worker_sid())?;
        phase = LocalTlsProvisionStage::OwnedOperator;
        let private = private_root::MachinePrivateRoot::prepare()?;
        let account_sid =
            operator_account::verify_owned_operator_instance(private.path(), instance)?;
        if account_sid != policy.operator_sid() {
            return Err(IdentityDenied);
        }
        phase = LocalTlsProvisionStage::IssueAndStore;
        issue_local_tls_at(&root, private.path(), instance, &guard)?;
        phase = LocalTlsProvisionStage::Publish;
        // Use the already reviewed, native protected import and Node certificate
        // verifier; only upon atomic host publish are the TLS endpoints prepared.
        enrollment::stage_and_publish(
            &root.join("interaction-host"),
            &root.join("interaction-commission/enrollment-inbox"),
            enrollment::validate_staged,
        )
    })();
    result.map_err(|_| phase)
}

/// Exact local-issuer retirement is only possible after SCM is absent. It
/// retires the receipt-owned host and inbox copies plus the pinned LSA key.
pub fn retire_installed_local_tls() -> Result<bool, IdentityDenied> {
    let guard = CommissionLock::acquire()?;
    let root = fixed_root()?;
    let manager = manager()?;
    if open_existing(&manager, LAUNCHER)?.is_some()
        || open_existing(&manager, HOST)?.is_some()
        || enrollment::absent(&root.join(RECEIPT)).is_err()
    {
        return Err(IdentityDenied);
    }
    let Some(private) = private_root::MachinePrivateRoot::existing()? else {
        return Ok(false);
    };
    let final_record = read_receipt_at(private.path(), LOCAL_PKI_RECEIPT)?;
    let pending = read_receipt_at(private.path(), LOCAL_PKI_PENDING)?;
    let Some(record) = final_record.as_ref().or(pending.as_ref()) else {
        return Ok(false);
    };
    retire_local_tls_at(&root, private.path(), &record.instance, &guard)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installed_local_tls_failure_phase_codes_are_distinct_and_nonsecret() {
        let expected = [
            (LocalTlsProvisionStage::Lock, 32),
            (LocalTlsProvisionStage::Installation, 33),
            (LocalTlsProvisionStage::Policy, 34),
            (LocalTlsProvisionStage::OwnedOperator, 35),
            (LocalTlsProvisionStage::IssueAndStore, 36),
            (LocalTlsProvisionStage::Publish, 37),
        ];
        let mut unique = std::collections::BTreeSet::new();
        for (stage, code) in expected {
            assert_eq!(stage.exit_code(), code);
            assert!(unique.insert(code));
        }
        assert_eq!(unique.len(), 6);
        assert!(!unique.contains(&4));
        assert!(!unique.contains(&29));
    }
    #[test]
    #[ignore = "disposable administrator-owned real NTFS issuer staging on Windows"]
    fn real_local_issuer_enters_only_the_exact_protected_five_file_inbox_and_retires() {
        let fixture = tempfile::Builder::new()
            .prefix("RDC-local-issuer-stage-")
            .tempdir_in(std::env::var_os("ProgramFiles").unwrap())
            .unwrap();
        let root = fixture.path();
        let commission = root.join("interaction-commission");
        enrollment::new_dir(&commission).unwrap();
        enrollment::new_file(
            &commission.join("RDesktopCommander.InteractionCommission.exe"),
            b"native-test-registrar",
        )
        .unwrap();
        let tls = LocalTlsBundle::issue("0123456789abcdef0123456789abcdef").unwrap();
        let lock = CommissionLock::acquire().unwrap();
        stage_local_bundle_at(root, &tls, &lock).unwrap();
        let inbox = commission.join("enrollment-inbox");
        for (name, expected) in tls.exported_host_files() {
            assert_eq!(
                std::fs::read(inbox.join(name)).unwrap(),
                expected.as_bytes()
            );
        }
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 5);
        assert!(!inbox.join("ca.key").exists());
        assert!(!inbox.join("host.key").exists());
        assert!(stage_local_bundle_at(root, &tls, &lock).is_err());
        enrollment::discard_inbox_at(root).unwrap();
        assert!(!inbox.exists());
        println!("WINDOWS_NATIVE_LOCAL_PKI_PROTECTED_INBOX_LIFECYCLE_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "isolated real Windows LSA and admin-only NTFS issuance and exact retirement"]
    fn real_local_tls_issuance_and_retirement_are_receipt_bound() {
        let install = tempfile::Builder::new()
            .prefix("RDC-Issued-Local-TLS-")
            .tempdir_in(std::env::var_os("ProgramFiles").unwrap())
            .unwrap();
        let root = install.path();
        enrollment::new_dir(&root.join("interaction-host")).unwrap();
        let commission = root.join("interaction-commission");
        enrollment::new_dir(&commission).unwrap();
        enrollment::new_file(
            &commission.join("RDesktopCommander.InteractionCommission.exe"),
            b"fixed-native-test-registrar",
        )
        .unwrap();
        let instance = random_instance().unwrap();
        let private = private_root::MachinePrivateRoot::common_appdata()
            .unwrap()
            .join(format!("RDC-LocalTLS-Test-{instance}"));
        private_root::MachinePrivateRoot::create_dir_admin(&private).unwrap();
        let guard = CommissionLock::acquire().unwrap();
        let outcome = (|| {
            issue_local_tls_at(root, &private, &instance, &guard)?;
            let vault = credential_vault::LocalOperatorVault::under_existing_guard(&guard)?;
            let key = credential_vault::TlsClientSecretKey::from_instance(&instance)?;
            if vault.load_tls_client(&key)?.is_none() {
                return Err(IdentityDenied);
            }
            if issue_local_tls_at(root, &private, &instance, &guard).is_ok() {
                return Err(IdentityDenied);
            }
            // A same-named but altered server certificate is never retired
            // as product-owned. Verify no LSA or receipt was touched.
            let certificate = commission.join("enrollment-inbox/server.pem");
            let original = fs::read(&certificate).map_err(|_| IdentityDenied)?;
            fs::write(&certificate, b"untrusted replacement").map_err(|_| IdentityDenied)?;
            if retire_local_tls_at(root, &private, &instance, &guard).is_ok()
                || vault.load_tls_client(&key)?.is_none()
                || read_receipt_at(&private, LOCAL_PKI_RECEIPT)?.is_none()
            {
                return Err(IdentityDenied);
            }
            fs::write(&certificate, original).map_err(|_| IdentityDenied)?;
            Ok::<(), IdentityDenied>(())
        })();
        let cleaned = retire_local_tls_at(root, &private, &instance, &guard);
        assert!(
            cleaned.unwrap(),
            "native private certificate cleanup incomplete"
        );
        outcome.unwrap();
        assert!(!private.join(LOCAL_PKI_PENDING).exists());
        assert!(!private.join(LOCAL_PKI_RECEIPT).exists());
        assert!(!commission.join("enrollment-inbox").exists());
        private_root::MachinePrivateRoot::retire_empty_directory(&private).unwrap();
        println!("WINDOWS_NATIVE_LOCAL_TLS_RECEIPT_ISSUE_RETIRE_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "requires real compiled Node interaction host and administrator-only disposable Windows files"]
    fn real_node_host_validates_native_local_tls_and_exact_retirement() {
        let node = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_NODE").unwrap());
        let bundle = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_BUNDLE").unwrap());
        assert!(node.is_absolute() && bundle.is_absolute());
        let fixture = tempfile::Builder::new()
            .prefix("RDC-Native-TLS-Node-")
            .tempdir_in(std::env::var_os("ProgramFiles").unwrap())
            .unwrap();
        let root = fixture.path();
        let host = root.join("interaction-host");
        enrollment::new_dir(&host).unwrap();
        enrollment::new_dir(&host.join("runtime")).unwrap();
        enrollment::new_dir(&host.join("dist")).unwrap();
        enrollment::new_file(
            &host.join("RDesktopCommander.InteractionHost.exe"),
            b"fixture",
        )
        .unwrap();
        enrollment::new_file(&host.join("runtime/node.exe"), &fs::read(node).unwrap()).unwrap();
        enrollment::new_file(
            &host.join("dist/interaction-host.bundle.mjs"),
            &fs::read(bundle).unwrap(),
        )
        .unwrap();
        let commission = root.join("interaction-commission");
        enrollment::new_dir(&commission).unwrap();
        enrollment::new_file(
            &commission.join("RDesktopCommander.InteractionCommission.exe"),
            b"fixture",
        )
        .unwrap();
        let instance = random_instance().unwrap();
        let private = private_root::MachinePrivateRoot::common_appdata()
            .unwrap()
            .join(format!("RDC-LocalTLS-NodeTest-{instance}"));
        private_root::MachinePrivateRoot::create_dir_admin(&private).unwrap();
        let guard = CommissionLock::acquire().unwrap();
        let result = (|| {
            issue_local_tls_at(root, &private, &instance, &guard)?;
            enrollment::stage_and_publish(
                &host,
                &commission.join("enrollment-inbox"),
                enrollment::validate_staged,
            )?;
            enrollment::verify_installed_at(&host)?;
            Ok::<(), IdentityDenied>(())
        })();
        let cleaned = retire_local_tls_at(root, &private, &instance, &guard);
        assert!(
            cleaned.unwrap(),
            "native TLS credential retirement must complete"
        );
        assert!(!host.join("pki").exists());
        assert!(!host.join("pki.pending").exists());
        assert!(!commission.join("enrollment-inbox").exists());
        private_root::MachinePrivateRoot::retire_empty_directory(&private).unwrap();
        result.unwrap();
        println!("WINDOWS_NATIVE_LOCAL_TLS_NODE_HOST_CRYPTO_AND_RETIRE_PASS_NONRELEASE");
    }

    #[test]
    fn issuer_receipt_is_canonical_and_bound_to_all_role_certificates_and_client_secret() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let bundle = LocalTlsBundle::issue(nonce).unwrap();
        let receipt = LocalTlsReceipt::issue(nonce, &bundle).unwrap();
        let bytes = receipt.encode().unwrap();
        assert_eq!(LocalTlsReceipt::parse(&bytes, nonce).unwrap(), receipt);
        let different = LocalTlsBundle::issue(nonce).unwrap();
        assert_ne!(LocalTlsReceipt::issue(nonce, &different).unwrap(), receipt);
        assert!(LocalTlsReceipt::parse(&bytes, "bad").is_err());
        let mut altered = String::from_utf8(bytes).unwrap();
        altered.insert_str(altered.len() - 1, ",\"foreign\":true");
        assert!(LocalTlsReceipt::parse(altered.as_bytes(), nonce).is_err());
        assert!(LocalTlsReceipt::parse(b"{}", nonce).is_err());
    }

    #[test]
    fn native_ca_signs_role_restricted_server_and_client_certificates() {
        use x509_parser::parse_x509_certificate;
        let bundle = LocalTlsBundle::issue("0123456789abcdef0123456789abcdef").unwrap();
        let (_, ca) = parse_x509_certificate(bundle.ca_der()).unwrap();
        let (_, server) = parse_x509_certificate(bundle.server_der()).unwrap();
        let (_, host) = parse_x509_certificate(bundle.host_der()).unwrap();
        ca.verify_signature(None).unwrap();
        server.verify_signature(Some(ca.public_key())).unwrap();
        host.verify_signature(Some(ca.public_key())).unwrap();
        assert!(ca.basic_constraints().unwrap().unwrap().value.ca);
        assert!(!server
            .basic_constraints()
            .unwrap()
            .is_some_and(|b| b.value.ca));
        assert!(!host
            .basic_constraints()
            .unwrap()
            .is_some_and(|b| b.value.ca));
        let server_usage = server.extended_key_usage().unwrap().unwrap().value;
        let host_usage = host.extended_key_usage().unwrap().unwrap().value;
        assert!(server_usage.server_auth && !server_usage.client_auth);
        assert!(!host_usage.server_auth && host_usage.client_auth);
        assert!(server.subject_alternative_name().unwrap().is_some());
        assert!(bundle.port().parse::<u16>().unwrap() >= 1024);
    }

    #[test]
    fn local_issuer_generates_unique_server_and_client_keys_without_a_persisted_ca_key() {
        let first = LocalTlsBundle::issue("0123456789abcdef0123456789abcdef").unwrap();
        let second = LocalTlsBundle::issue("0123456789abcdef0123456789abcdef").unwrap();
        assert!(first.ca_pem().contains("BEGIN CERTIFICATE"));
        assert!(first.server_pem().contains("BEGIN CERTIFICATE"));
        assert!(first.host_pem().contains("BEGIN CERTIFICATE"));
        assert!(first.server_key_pem().contains("BEGIN PRIVATE KEY"));
        assert!(first.host_key_pem().contains("BEGIN PRIVATE KEY"));
        assert_ne!(first.server_key_pem(), first.host_key_pem());
        assert_ne!(first.ca_pem(), second.ca_pem());
        assert_ne!(first.server_pem(), second.server_pem());
        assert_eq!(first.exported_host_files().len(), 5);
        assert!(first.exported_host_files().iter().all(|(name, _)| {
            ["ca.pem", "server.pem", "server.key", "host.pem", "port.txt"].contains(name)
        }));
        assert!(!first
            .exported_host_files()
            .iter()
            .any(|(name, _)| name.ends_with("ca.key") || name.ends_with("host.key")));
    }
}
