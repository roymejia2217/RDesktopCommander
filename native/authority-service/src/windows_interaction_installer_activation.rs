//! Native installer-owned Computer Use activation. No browser, shell
//! scripts, user-supplied operator SID or remote request can grant roles.
use super::*;
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER},
    Security::{IsValidSid, LookupAccountNameW, SidTypeUser},
    System::RemoteDesktop::{
        ProcessIdToSessionId, WTSDomainName, WTSFreeMemory, WTSGetActiveConsoleSessionId,
        WTSQuerySessionInformationW, WTSUserName,
    },
};

struct WtsMemory(*mut u16);
impl Drop for WtsMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
}
fn session_field(session: u32, field: i32) -> Result<String, IdentityDenied> {
    let mut memory = ptr::null_mut();
    let mut size = 0u32;
    let status = unsafe {
        WTSQuerySessionInformationW(ptr::null_mut(), session, field, &mut memory, &mut size)
    };
    let owner = WtsMemory(memory);
    if status == 0 || owner.0.is_null() || !(4..=512).contains(&size) || !size.is_multiple_of(2) {
        return Err(IdentityDenied);
    }
    let units = unsafe { std::slice::from_raw_parts(owner.0, size as usize / 2) };
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .ok_or(IdentityDenied)?;
    if end == 0 || units[end..].iter().any(|&unit| unit != 0) {
        return Err(IdentityDenied);
    }
    let value = String::from_utf16(&units[..end]).map_err(|_| IdentityDenied)?;
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '@'))
    {
        return Err(IdentityDenied);
    }
    Ok(value)
}

/// Derived from the OS session rather than from the elevated installer's
/// current token, UAC credential account, environment or CLI arguments.
fn active_console_worker_sid() -> Result<Vec<u8>, IdentityDenied> {
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if console == u32::MAX || console == 0 {
        return Err(IdentityDenied);
    }
    let user = session_field(console, WTSUserName)?;
    let domain = session_field(console, WTSDomainName)?;
    let account: Vec<u16> = format!("{domain}\\{user}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut length = 0u32;
    let mut domain_length = 0u32;
    let mut kind = 0i32;
    let first = unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            ptr::null_mut(),
            &mut length,
            ptr::null_mut(),
            &mut domain_length,
            &mut kind,
        )
    };
    if first != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || !(12..=128).contains(&length)
        || !(2..=257).contains(&domain_length)
    {
        return Err(IdentityDenied);
    }
    let mut sid = vec![0u8; length as usize];
    let mut expected_domain = vec![0u16; domain_length as usize];
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut length,
            expected_domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        )
    } == 0
        || kind != SidTypeUser
        || length != sid.len() as u32
        || unsafe { IsValidSid(sid.as_mut_ptr().cast()) } == 0
    {
        return Err(IdentityDenied);
    }
    identity::validate_worker_sid(&sid)?;
    Ok(sid)
}

/// Installer postinstall activation is a user-visible, opt-in action. A
/// service-session or a UAC credential from another logged-in user cannot
/// silently provision a desktop, even with administrative rights.
fn installer_session_admitted(current: u32, console: u32) -> bool {
    current != 0 && current != u32::MAX && current == console
}
fn require_installer_console_session() -> Result<(), IdentityDenied> {
    let mut session = 0u32;
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } == 0
        || !installer_session_admitted(session, unsafe { WTSGetActiveConsoleSessionId() })
    {
        return Err(IdentityDenied);
    }
    Ok(())
}

/// Stable, non-secret phase identifiers for a local, elevated installer.
/// No SID, account name, private key, OS error, or filesystem path is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledActivationStage {
    ConsoleSession,
    WorkerIdentity,
    InstalledRoot,
    ServicePreflight,
    PrivateRoot,
    OperatorAccount,
    IdentityAdmission,
    IdentityPolicy,
    LocalTls,
    LocalTlsProvisioning(local_pki::LocalTlsProvisionStage),
    Enrollment,
    ServiceRegistration,
}
impl InstalledActivationStage {
    pub fn code(self) -> &'static str {
        match self {
            Self::ConsoleSession => "E_INTERACTION_INSTALLER_CONSOLE_SESSION",
            Self::WorkerIdentity => "E_INTERACTION_INSTALLER_WORKER_IDENTITY",
            Self::InstalledRoot => "E_INTERACTION_INSTALLER_INSTALLED_ROOT",
            Self::ServicePreflight => "E_INTERACTION_INSTALLER_SERVICE_PREFLIGHT",
            Self::PrivateRoot => "E_INTERACTION_INSTALLER_PRIVATE_ROOT",
            Self::OperatorAccount => "E_INTERACTION_INSTALLER_OPERATOR_ACCOUNT",
            Self::IdentityAdmission => "E_INTERACTION_INSTALLER_IDENTITY_ADMISSION",
            Self::IdentityPolicy => "E_INTERACTION_INSTALLER_IDENTITY_POLICY",
            Self::LocalTls => "E_INTERACTION_INSTALLER_LOCAL_TLS",
            Self::LocalTlsProvisioning(phase) => phase.code(),
            Self::Enrollment => "E_INTERACTION_INSTALLER_ENROLLMENT",
            Self::ServiceRegistration => "E_INTERACTION_INSTALLER_SERVICE_REGISTRATION",
        }
    }
    /// Inno can observe the native process exit status, not its stderr.
    /// Reserve 4 for administrative refusal; each activation phase uses one
    /// bounded nonzero status without exporting any host-specific detail.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::ConsoleSession => 21,
            Self::WorkerIdentity => 22,
            Self::InstalledRoot => 23,
            Self::ServicePreflight => 24,
            Self::PrivateRoot => 25,
            Self::OperatorAccount => 26,
            Self::IdentityAdmission => 27,
            Self::IdentityPolicy => 28,
            Self::LocalTls => 29,
            Self::LocalTlsProvisioning(phase) => phase.exit_code(),
            Self::Enrollment => 30,
            Self::ServiceRegistration => 31,
        }
    }
}

/// One opt-in machine installation with demand-start SCM services that are
/// never automatically started by setup.
/// Native ownership receipts permit interruption recovery but a foreign
/// service, worker, account, certificate or mutable installed payload is
/// never adopted. No session, listener or remote grant is started here.
pub fn activate_installed_local() -> Result<(), IdentityDenied> {
    activate_installed_local_detailed().map_err(|_| IdentityDenied)
}

/// The exact same operation, with only a fixed privacy-safe phase verdict.
pub fn activate_installed_local_detailed() -> Result<(), InstalledActivationStage> {
    let mut stage = InstalledActivationStage::ConsoleSession;
    let result = (|| -> Result<(), IdentityDenied> {
        require_installer_console_session()?;
        stage = InstalledActivationStage::WorkerIdentity;
        let worker = active_console_worker_sid()?;
        let worker_text = sid_string(&worker)?;
        stage = InstalledActivationStage::InstalledRoot;
        let installed = fixed_root()?;
        stage = InstalledActivationStage::ServicePreflight;
        let manager = manager()?;
        let probe = RegistrationPlan::fixed(&installed, &random_instance()?)?;
        ensure_absent(&manager, &probe)?;
        enrollment::absent(&installed.join(RECEIPT))?;

        stage = InstalledActivationStage::PrivateRoot;
        let private = private_root::MachinePrivateRoot::prepare()?;
        let prior = operator_account::read_installed_owned_instance(private.path())?;
        let instance = match prior {
            Some(owned) => owned,
            None => {
                // An unrelated or unowned private record is never silently
                // attached to this installation by choosing a new nonce.
                if fs::read_dir(private.path())
                    .map_err(|_| IdentityDenied)?
                    .next()
                    .is_some()
                {
                    return Err(IdentityDenied);
                }
                random_instance()?
            }
        };
        drop(private);
        stage = InstalledActivationStage::OperatorAccount;
        let operator_text = operator_account::provision_installed_operator(&instance)?;
        stage = InstalledActivationStage::IdentityAdmission;
        let operator = crate::windows_interaction_authorization::parse_account_sid(&operator_text)?;
        identity::validate_existing_policy(&operator, &worker)?;

        stage = InstalledActivationStage::IdentityPolicy;
        let published_policy = installed.join("interaction-policy.json");
        if enrollment::absent(&published_policy).is_ok() {
            identity::prepare_identities(&operator_text, &worker_text)?;
        } else {
            let policy = OperatorPolicy::load_at_image(
                &installed.join("RDesktopCommander.InteractionLauncher.exe"),
            )?;
            if policy.operator_sid() != operator || policy.worker_sid() != worker {
                return Err(IdentityDenied);
            }
        }

        stage = InstalledActivationStage::LocalTls;
        let private = private_root::MachinePrivateRoot::existing()?.ok_or(IdentityDenied)?;
        if enrollment::absent(&private.path().join("interaction-local-pki.pending")).is_err() {
            // A partial TLS publication requires verified retirement, never
            // blind rerolling of CA and host keys.
            return Err(IdentityDenied);
        }
        if enrollment::absent(&private.path().join("interaction-local-pki.receipt")).is_ok() {
            local_pki::issue_installed_local_tls_detailed(&instance).map_err(|phase| {
                stage = InstalledActivationStage::LocalTlsProvisioning(phase);
                IdentityDenied
            })?;
        }
        stage = InstalledActivationStage::Enrollment;
        verify_prepared_enrollment().map_err(|_| IdentityDenied)?;
        stage = InstalledActivationStage::ServiceRegistration;
        register_prepared_services().map_err(|_| IdentityDenied)
    })();
    result.map_err(|_| stage)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installer_session_gate_rejects_service_foreign_and_transitional_sessions() {
        for (calling, console) in [
            (0, 1),
            (1, 0),
            (u32::MAX, 1),
            (1, u32::MAX),
            (1, 2),
            (2, 1),
            (0, 0),
        ] {
            assert!(!installer_session_admitted(calling, console));
        }
        assert!(installer_session_admitted(1, 1));
        assert!(installer_session_admitted(4, 4));
    }
    #[test]
    fn installer_failure_stage_verdicts_are_fixed_redacted_and_independent_of_os_details() {
        let expected = [
            (
                InstalledActivationStage::ConsoleSession,
                "E_INTERACTION_INSTALLER_CONSOLE_SESSION",
            ),
            (
                InstalledActivationStage::WorkerIdentity,
                "E_INTERACTION_INSTALLER_WORKER_IDENTITY",
            ),
            (
                InstalledActivationStage::InstalledRoot,
                "E_INTERACTION_INSTALLER_INSTALLED_ROOT",
            ),
            (
                InstalledActivationStage::ServicePreflight,
                "E_INTERACTION_INSTALLER_SERVICE_PREFLIGHT",
            ),
            (
                InstalledActivationStage::PrivateRoot,
                "E_INTERACTION_INSTALLER_PRIVATE_ROOT",
            ),
            (
                InstalledActivationStage::OperatorAccount,
                "E_INTERACTION_INSTALLER_OPERATOR_ACCOUNT",
            ),
            (
                InstalledActivationStage::IdentityAdmission,
                "E_INTERACTION_INSTALLER_IDENTITY_ADMISSION",
            ),
            (
                InstalledActivationStage::IdentityPolicy,
                "E_INTERACTION_INSTALLER_IDENTITY_POLICY",
            ),
            (
                InstalledActivationStage::LocalTls,
                "E_INTERACTION_INSTALLER_LOCAL_TLS",
            ),
            (
                InstalledActivationStage::Enrollment,
                "E_INTERACTION_INSTALLER_ENROLLMENT",
            ),
            (
                InstalledActivationStage::ServiceRegistration,
                "E_INTERACTION_INSTALLER_SERVICE_REGISTRATION",
            ),
        ];
        for (stage, code) in expected {
            assert_eq!(stage.code(), code);
            assert!(code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
        }
        let denial: Result<(), IdentityDenied> = Err(IdentityDenied);
        assert_eq!(
            denial.map_err(|_| InstalledActivationStage::IdentityPolicy),
            Err(InstalledActivationStage::IdentityPolicy)
        );
    }
    #[test]
    fn installer_phase_exit_statuses_are_unique_and_reserved_from_admin_denial() {
        let stages = [
            InstalledActivationStage::ConsoleSession,
            InstalledActivationStage::WorkerIdentity,
            InstalledActivationStage::InstalledRoot,
            InstalledActivationStage::ServicePreflight,
            InstalledActivationStage::PrivateRoot,
            InstalledActivationStage::OperatorAccount,
            InstalledActivationStage::IdentityAdmission,
            InstalledActivationStage::IdentityPolicy,
            InstalledActivationStage::LocalTls,
            InstalledActivationStage::Enrollment,
            InstalledActivationStage::ServiceRegistration,
        ];
        let mut unique = std::collections::BTreeSet::new();
        for stage in stages {
            let status = stage.exit_code();
            assert!((21..=31).contains(&status));
            assert!(unique.insert(status), "ambiguous installer failure stage");
        }
        assert_eq!(unique.len(), 11);
        assert!(!unique.contains(&4)); // actual Windows administrator-denied exit
    }
    #[test]
    fn installer_preserves_exact_local_tls_phase_verdict() {
        for subphase in [
            local_pki::LocalTlsProvisionStage::Lock,
            local_pki::LocalTlsProvisionStage::Installation,
            local_pki::LocalTlsProvisionStage::Policy,
            local_pki::LocalTlsProvisionStage::OwnedOperator,
            local_pki::LocalTlsProvisionStage::IssueAndStore,
            local_pki::LocalTlsProvisionStage::Publish,
        ] {
            let stage = InstalledActivationStage::LocalTlsProvisioning(subphase);
            assert_eq!(stage.exit_code(), subphase.exit_code());
            assert_eq!(stage.code(), subphase.code());
            assert_ne!(
                stage.exit_code(),
                InstalledActivationStage::LocalTls.exit_code()
            );
        }
    }
    #[test]
    #[ignore = "requires an active local Windows console with a real local SAM account"]
    fn native_windows_console_worker_is_derived_from_wts_not_caller_environment() {
        let sid = active_console_worker_sid().unwrap();
        identity::validate_worker_sid(&sid).unwrap();
        let text = sid_string(&sid).unwrap();
        assert!(text.starts_with("S-1-5-21-"));
        assert!(crate::windows_interaction_authorization::parse_account_sid(&text).is_ok());
        println!("WINDOWS_NATIVE_ACTIVE_CONSOLE_SAM_WORKER_ADMISSION_PASS_NONRELEASE");
    }
}
