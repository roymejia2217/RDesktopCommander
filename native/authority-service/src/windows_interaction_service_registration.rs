//! Administrative service registration for an independently prepared interaction
//! installation. No MCP entrypoint, account creation, credential export or service
//! startup. A durable receipt precedes every SCM mutation.
use crate::{
    windows_interaction_authorization::{exact_policy_acl, OperatorPolicy},
    windows_interaction_host::{host_custody_inventory, HostLayoutFailure, HostPayload},
    windows_interaction_pipe::sid_string,
    windows_token, IdentityDenied,
};
use std::{
    ffi::{c_void, OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr,
};
use windows_service::{
    service::{
        Service, ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceSidType, ServiceStartType,
        ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{
        LocalFree, ERROR_SERVICE_DOES_NOT_EXIST, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_SERVICE,
        },
        GetSecurityDescriptorDacl, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, FileDispositionInfo, GetFileInformationByHandle, SetFileInformationByHandle,
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, DELETE, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
    },
    System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, QueryServiceConfig2W,
        SetServiceObjectSecurity, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
        SERVICE_CONFIG_TRIGGER_INFO, SERVICE_NO_CHANGE, SERVICE_REQUIRED_PRIVILEGES_INFOW,
        SERVICE_TRIGGER_INFO,
    },
};

#[path = "windows_interaction_enrollment.rs"]
mod enrollment;
pub use enrollment::{
    discard_enrollment, discard_enrollment_inbox, import_enrollment, prepare_enrollment_inbox,
    stage_external_issuer,
};

#[path = "windows_interaction_identity.rs"]
mod identity;
pub use identity::{check_provisioned_identities, discard_identities, prepare_identities};
#[path = "windows_interaction_quiescence.rs"]
mod quiescence;
pub use quiescence::quiesce_owned_services;
#[cfg(test)]
pub(crate) use quiescence::{quiescence_action, QuiescenceAction};
#[path = "windows_interaction_credential_vault.rs"]
mod credential_vault;
#[path = "windows_interaction_local_pki.rs"]
mod local_pki;
pub use local_pki::{issue_installed_local_tls, retire_installed_local_tls};
#[path = "windows_interaction_installer_activation.rs"]
mod installer_activation;
#[path = "windows_interaction_operator_account.rs"]
mod operator_account;
#[path = "windows_interaction_private_root.rs"]
mod private_root;
pub use installer_activation::{activate_installed_local, activate_installed_local_detailed};
pub use operator_account::{provision_installed_operator, retire_installed_operator};
#[path = "windows_interaction_managed_session.rs"]
mod managed_session;
pub use managed_session::{begin_managed_session, stop_managed_session};
#[path = "windows_interaction_decommission.rs"]
mod decommission;
pub use credential_vault::{LocalOperatorVault, OperatorSecret, OperatorSecretKey};
pub use decommission::decommission_owned_interaction;
#[cfg(test)]
pub(crate) use decommission::{next_decommission_stage, DecommissionSnapshot, DecommissionStage};

const LAUNCHER: &str = "RDesktopCommanderInteractionLauncher";
const HOST: &str = "RDesktopCommanderInteractionHost";
const RECEIPT: &str = "interaction-services.receipt";
const LAUNCHER_PRIVILEGES: &[&str] = &[
    "SeTcbPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeImpersonatePrivilege",
    "SeChangeNotifyPrivilege",
];
const HOST_PRIVILEGES: &[&str] = &["SeChangeNotifyPrivilege"];
const ADMIN_SERVICE_ACL: &str = "O:BAD:P(A;;0xf01ff;;;SY)(A;;0xf01ff;;;BA)";
const RECEIPT_ACL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

pub(super) struct Definition {
    name: String,
    image: PathBuf,
    account: Option<String>,
    display: String,
    pub(super) sid_type: ServiceSidType,
    pub(super) privileges: &'static [&'static str],
}
impl Definition {
    pub(super) fn info(&self) -> ServiceInfo {
        ServiceInfo {
            name: self.name.clone().into(),
            display_name: self.display.clone().into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::Disabled,
            error_control: ServiceErrorControl::Normal,
            executable_path: self.image.clone(),
            launch_arguments: vec![],
            dependencies: vec![],
            account_name: self.account.clone().map(Into::into),
            account_password: None,
        }
    }
    fn verify_identity(&self, service: &Service) -> Result<(), IdentityDenied> {
        let c = service.query_config().map_err(|_| IdentityDenied)?;
        let image = self.image.to_str().ok_or(IdentityDenied)?;
        let expected = if image.contains(' ') {
            format!("\"{image}\"")
        } else {
            image.into()
        };
        let account = self.account.as_deref().unwrap_or("LocalSystem");
        if c.service_type != ServiceType::OWN_PROCESS
            || c.executable_path.as_os_str() != OsStr::new(&expected)
            || c.account_name.as_deref() != Some(OsStr::new(account))
            || c.display_name != OsStr::new(&self.display)
            || c.error_control != ServiceErrorControl::Normal
            || !c.dependencies.is_empty()
            || c.load_order_group.is_some()
            || !matches!(
                c.start_type,
                ServiceStartType::Disabled | ServiceStartType::OnDemand
            )
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }
    fn verify_configuration(&self, service: &Service, acl: &str) -> Result<(), IdentityDenied> {
        self.verify_identity(service)?;
        if service
            .get_config_service_sid_info()
            .map_err(|_| IdentityDenied)?
            != self.sid_type
            || service
                .get_failure_actions_on_non_crash_failures()
                .map_err(|_| IdentityDenied)?
            || service
                .get_failure_actions()
                .map_err(|_| IdentityDenied)?
                .actions
                .is_some_and(|a| !a.is_empty())
            || !no_triggers(service)?
            || required_privileges(service)? != sorted(self.privileges)
            || !exact_service_acl(service, acl)?
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }
    fn verify(
        &self,
        service: &Service,
        start: ServiceStartType,
        acl: &str,
    ) -> Result<(), IdentityDenied> {
        self.verify_configuration(service, acl)?;
        if service
            .query_config()
            .map_err(|_| IdentityDenied)?
            .start_type
            != start
            || service
                .query_status()
                .map_err(|_| IdentityDenied)?
                .current_state
                != ServiceState::Stopped
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }
}
pub(super) struct RegistrationPlan {
    pub(super) launcher: Definition,
    pub(super) host: Definition,
}
fn valid_instance(instance: &str) -> bool {
    instance.len() == 32
        && instance
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl RegistrationPlan {
    pub(super) fn fixed(root: &Path, instance: &str) -> Result<Self, IdentityDenied> {
        if !root.is_absolute()
            || !valid_instance(instance)
            || !matches!(
                root.file_name().and_then(OsStr::to_str),
                Some("RDesktopCommander" | "RDesktopCommander Managed Candidate")
            )
        {
            return Err(IdentityDenied);
        }
        Ok(Self::for_names(root, instance, LAUNCHER, HOST))
    }
    fn for_names(root: &Path, instance: &str, launcher: &str, host: &str) -> Self {
        Self {
            launcher: Definition {
                name: launcher.into(),
                image: root.join("RDesktopCommander.InteractionLauncher.exe"),
                account: None,
                display: format!("{launcher} ({instance})"),
                sid_type: ServiceSidType::Unrestricted,
                privileges: LAUNCHER_PRIVILEGES,
            },
            host: Definition {
                name: host.into(),
                image: root
                    .join("interaction-host")
                    .join("RDesktopCommander.InteractionHost.exe"),
                account: Some(format!(r"NT SERVICE\{host}")),
                display: format!("{host} ({instance})"),
                sid_type: ServiceSidType::Restricted,
                privileges: HOST_PRIVILEGES,
            },
        }
    }
}
fn sorted(privileges: &[&str]) -> Vec<String> {
    let mut result: Vec<_> = privileges.iter().map(|p| (*p).into()).collect();
    result.sort();
    result
}
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

struct Descriptor(*mut c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}
impl Descriptor {
    fn parse(sddl: &str) -> Result<Self, IdentityDenied> {
        let mut raw = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                1,
                &mut raw,
                ptr::null_mut(),
            )
        } == 0
            || raw.is_null()
        {
            return Err(IdentityDenied);
        }
        Ok(Self(raw))
    }
    fn aces(&self) -> Result<Vec<Vec<u8>>, IdentityDenied> {
        let (mut present, mut defaulted) = (0, 0);
        let mut acl = ptr::null_mut();
        if unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut acl, &mut defaulted) } == 0
            || present == 0
            || defaulted != 0
        {
            return Err(IdentityDenied);
        }
        // The descriptor is an OS-created LocalFree allocation retained here.
        let mut aces = unsafe { crate::windows_acl_snapshot::copy_service_aces(self.0, acl)? };
        aces.sort();
        Ok(aces)
    }
}
fn open_host_acl_object(path: &Path, directory: bool) -> Result<File, IdentityDenied> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, WRITE_DAC,
    };
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ | WRITE_DAC)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        )
        .open(path)
        .map_err(|_| IdentityDenied)?;
    let metadata = file.metadata().map_err(|_| IdentityDenied)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
        || unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(IdentityDenied);
    }
    Ok(file)
}

fn file_has_acl(file: &File, expected: &Descriptor) -> Result<bool, IdentityDenied> {
    let mut actual = crate::windows_acl_snapshot::trusted_file_aces(file)?;
    actual.sort();
    Ok(actual == expected.aces()?)
}

fn set_file_dacl(file: &File, expected: &Descriptor) -> Result<(), IdentityDenied> {
    use windows_sys::Win32::Security::{
        Authorization::{SetSecurityInfo, SE_FILE_OBJECT},
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let (mut present, mut defaulted) = (0, 0);
    let mut acl = ptr::null_mut();
    if unsafe { GetSecurityDescriptorDacl(expected.0, &mut present, &mut acl, &mut defaulted) } == 0
        || present == 0
        || defaulted != 0
        || acl.is_null()
    {
        return Err(IdentityDenied);
    }
    // The handle is pinned, the DACL is noninheriting and administrator-owned.
    // Do not modify owner or any data, and verify the exact applied ACL.
    if unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null_mut(),
        )
    } != 0
        || !file_has_acl(file, expected)?
    {
        return Err(IdentityDenied);
    }
    Ok(())
}

struct HostCustodyTransition {
    // true means the object originally had only SYSTEM/Administrators access.
    objects: Vec<(File, bool)>,
    admin: Descriptor,
    host: Option<Descriptor>,
}

impl HostCustodyTransition {
    fn prepare(root: &Path, host_sid: Option<&[u8]>) -> Result<Self, IdentityDenied> {
        let admin = Descriptor::parse(RECEIPT_ACL)?;
        let host = host_sid
            .map(|sid| {
                let sid = sid_string(sid)?;
                if !sid.starts_with("S-1-5-80-") {
                    return Err(IdentityDenied);
                }
                Descriptor::parse(&format!("{RECEIPT_ACL}(A;;0x1200a9;;;{sid})"))
            })
            .transpose()?;
        let inventory = host_custody_inventory(root)?;
        let mut objects = Vec::with_capacity(inventory.len());
        for (path, directory) in &inventory {
            let file = open_host_acl_object(path, *directory)?;
            let admin_only = file_has_acl(&file, &admin)?;
            if !admin_only
                && !match &host {
                    Some(expected) => file_has_acl(&file, expected)?,
                    None => false,
                }
            {
                return Err(IdentityDenied);
            }
            objects.push((file, admin_only));
        }
        // All parent directories and files are pinned and trusted before any
        // mutation; reject a changed inventory rather than traversing it.
        if host_custody_inventory(root)? != inventory {
            return Err(IdentityDenied);
        }
        Ok(Self {
            objects,
            admin,
            host,
        })
    }

    fn grant(&self) -> Result<(), IdentityDenied> {
        let host = self.host.as_ref().ok_or(IdentityDenied)?;
        for (file, admin_only) in &self.objects {
            if *admin_only {
                set_file_dacl(file, host)?;
            }
        }
        self.verify(host)
    }

    fn verify(&self, expected: &Descriptor) -> Result<(), IdentityDenied> {
        for (file, _) in &self.objects {
            if !file_has_acl(file, expected)? {
                return Err(IdentityDenied);
            }
        }
        Ok(())
    }

    fn restore(&self) -> Result<(), IdentityDenied> {
        // Attempt every owned object even if an earlier restoration failed.
        let mut failed = false;
        for (file, admin_only) in self.objects.iter().rev() {
            let expected = if *admin_only {
                &self.admin
            } else {
                self.host.as_ref().ok_or(IdentityDenied)?
            };
            if !file_has_acl(file, expected).unwrap_or(false)
                && set_file_dacl(file, expected).is_err()
            {
                failed = true;
            }
        }
        if failed {
            Err(IdentityDenied)
        } else {
            Ok(())
        }
    }

    fn retire(&self) -> Result<(), IdentityDenied> {
        // After stopped services have been disabled, do not restore host
        // access on failure. The durable receipt fences incomplete retirement.
        let mut failed = false;
        for (file, _) in self.objects.iter().rev() {
            if !file_has_acl(file, &self.admin).unwrap_or(false)
                && set_file_dacl(file, &self.admin).is_err()
            {
                failed = true;
            }
        }
        if failed {
            return Err(IdentityDenied);
        }
        self.verify(&self.admin)
    }
}

fn exact_service_acl(service: &Service, sddl: &str) -> Result<bool, IdentityDenied> {
    let expected = Descriptor::parse(sddl)?.aces()?;
    let mut raw = ptr::null_mut();
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            service.raw_handle(),
            SE_SERVICE,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut raw,
        )
    };
    let actual = Descriptor(raw);
    if status != 0 || raw.is_null() || owner.is_null() || acl.is_null() {
        #[cfg(test)]
        eprintln!("SCM_QUERY_SECURITY status={status}");
        return Err(IdentityDenied);
    }
    if unsafe {
        IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0
            && IsWellKnownSid(owner, WinLocalSystemSid) == 0
    } {
        return Err(IdentityDenied);
    }
    Ok(actual.aces()? == expected)
}
fn set_service_acl(service: &Service, sddl: &str) -> Result<(), IdentityDenied> {
    let descriptor = Descriptor::parse(sddl)?;
    if unsafe {
        SetServiceObjectSecurity(
            service.raw_handle(),
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            descriptor.0,
        )
    } == 0
        || !exact_service_acl(service, sddl)?
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn configure(service: &Service, definition: &Definition, acl: &str) -> Result<(), IdentityDenied> {
    set_service_acl(service, acl)?;
    service
        .set_config_service_sid_info(definition.sid_type)
        .map_err(|_| IdentityDenied)?;
    let mut names: Vec<u16> = definition
        .privileges
        .iter()
        .flat_map(|p| wide(p))
        .chain(Some(0))
        .collect();
    let mut info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
        pmszRequiredPrivileges: names.as_mut_ptr(),
    };
    if unsafe {
        ChangeServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            (&mut info as *mut SERVICE_REQUIRED_PRIVILEGES_INFOW).cast(),
        )
    } == 0
    {
        return Err(IdentityDenied);
    }
    definition.verify(service, ServiceStartType::Disabled, acl)
}
fn required_privileges(service: &Service) -> Result<Vec<String>, IdentityDenied> {
    // Fixed, aligned, initialized buffer; the SCM-owned pointer must remain inside it.
    let mut buffer = [0usize; 1024];
    let mut required = 0;
    let size = std::mem::size_of_val(&buffer);
    if unsafe {
        QueryServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            buffer.as_mut_ptr().cast(),
            size as u32,
            &mut required,
        )
    } == 0
    {
        return Err(IdentityDenied);
    }
    let pointer = buffer[0];
    let base = buffer.as_ptr() as usize;
    let offset = pointer.checked_sub(base).ok_or(IdentityDenied)?;
    if offset < std::mem::size_of::<SERVICE_REQUIRED_PRIVILEGES_INFOW>()
        || offset >= size
        || !offset.is_multiple_of(2)
    {
        return Err(IdentityDenied);
    }
    // The range is wholly inside the initialized aligned output buffer.
    let units = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().cast::<u8>().add(offset).cast::<u16>(),
            (size - offset) / 2,
        )
    };
    let end = units
        .windows(2)
        .position(|p| p == [0, 0])
        .ok_or(IdentityDenied)?;
    let mut names = units[..end]
        .split(|&v| v == 0)
        .map(|v| String::from_utf16(v).map_err(|_| IdentityDenied))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}
fn no_triggers(service: &Service) -> Result<bool, IdentityDenied> {
    let mut info = SERVICE_TRIGGER_INFO::default();
    let mut needed = 0;
    if unsafe {
        QueryServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_TRIGGER_INFO,
            (&mut info as *mut SERVICE_TRIGGER_INFO).cast(),
            std::mem::size_of_val(&info) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(IdentityDenied);
    }
    Ok(info.cTriggers == 0)
}
fn start_type(service: &Service, start: ServiceStartType) -> Result<(), IdentityDenied> {
    if unsafe {
        ChangeServiceConfigW(
            service.raw_handle(),
            SERVICE_NO_CHANGE,
            start.to_raw(),
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    } == 0
        || service
            .query_config()
            .map_err(|_| IdentityDenied)?
            .start_type
            != start
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn open_existing(manager: &ServiceManager, name: &str) -> Result<Option<Service>, IdentityDenied> {
    match manager.open_service(name, ServiceAccess::ALL_ACCESS) {
        Ok(service) => Ok(Some(service)),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(error) => {
            #[cfg(test)]
            eprintln!("SCM_OPEN_EXISTING {error:?}");
            let _ = error;
            Err(IdentityDenied)
        }
    }
}
fn ensure_absent(manager: &ServiceManager, plan: &RegistrationPlan) -> Result<(), IdentityDenied> {
    for name in [&plan.host.name, &plan.launcher.name] {
        if open_existing(manager, name)?.is_some() {
            return Err(IdentityDenied);
        }
    }
    Ok(())
}
fn manager() -> Result<ServiceManager, IdentityDenied> {
    ServiceManager::local_computer(
        None::<&OsStr>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|_| IdentityDenied)
}
struct OwnedPair {
    host: Option<Service>,
    launcher: Option<Service>,
}
impl OwnedPair {
    fn new() -> Self {
        Self {
            host: None,
            launcher: None,
        }
    }
    fn disable_stopped(&self) -> Result<(), IdentityDenied> {
        // Never delete or alter custody of a running or unverified service.
        for service in [&self.launcher, &self.host].into_iter().flatten() {
            start_type(service, ServiceStartType::Disabled)?;
            if service
                .query_status()
                .map_err(|_| IdentityDenied)?
                .current_state
                != ServiceState::Stopped
            {
                return Err(IdentityDenied);
            }
        }
        Ok(())
    }
    fn rollback(&mut self) -> Result<(), IdentityDenied> {
        self.disable_stopped()?;
        for slot in [&mut self.launcher, &mut self.host] {
            if let Some(service) = slot.as_ref() {
                service.delete().map_err(|_| IdentityDenied)?;
            }
            *slot = None;
        }
        Ok(())
    }
}
fn register_pair_transaction<S>(
    manager: &ServiceManager,
    plan: &RegistrationPlan,
    state: &mut S,
    prepare: impl FnOnce(&mut S) -> Result<String, IdentityDenied>,
    restore: impl FnOnce(&mut S) -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    ensure_absent(manager, plan)?;
    let mut owned = OwnedPair::new();
    let result = (|| {
        owned.host = Some(
            manager
                .create_service(&plan.host.info(), ServiceAccess::ALL_ACCESS)
                .map_err(|error| {
                    #[cfg(test)]
                    eprintln!("SCM_CREATE_HOST {error:?}");
                    let _ = error;
                    IdentityDenied
                })?,
        );
        let host = owned.host.as_ref().ok_or(IdentityDenied)?;
        configure(host, &plan.host, ADMIN_SERVICE_ACL)?;
        // The restricted virtual identity now resolves. Validate independently
        // prepared host custody before registering or enabling the launcher.
        let launcher_acl = prepare(state)?;
        owned.launcher = Some(
            manager
                .create_service(&plan.launcher.info(), ServiceAccess::ALL_ACCESS)
                .map_err(|_| IdentityDenied)?,
        );
        let launcher = owned.launcher.as_ref().ok_or(IdentityDenied)?;
        configure(launcher, &plan.launcher, &launcher_acl)?;
        start_type(host, ServiceStartType::OnDemand)?;
        start_type(launcher, ServiceStartType::OnDemand)?;
        plan.host
            .verify(host, ServiceStartType::OnDemand, ADMIN_SERVICE_ACL)?;
        plan.launcher
            .verify(launcher, ServiceStartType::OnDemand, &launcher_acl)?;
        Ok(())
    })();
    if result.is_err() {
        // Restore file custody while the disabled service SID still resolves.
        // On restoration failure preserve the records and durable receipt for
        // explicit recovery, rather than deleting the identity first.
        owned.disable_stopped()?;
        restore(state)?;
        owned.rollback()?;
    }
    result
}
#[cfg(test)]
fn register_pair<P>(
    manager: &ServiceManager,
    plan: &RegistrationPlan,
    prepare: impl FnOnce() -> Result<(String, P), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    register_pair_transaction(
        manager,
        plan,
        &mut None,
        |state| {
            let (acl, pins) = prepare()?;
            *state = Some(pins);
            Ok(acl)
        },
        |_| Ok(()),
    )
}
fn verify_receipt_file(file: &File) -> Result<(), IdentityDenied> {
    let meta = file.metadata().map_err(|_| IdentityDenied)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.nNumberOfLinks != 1
        || !exact_policy_acl(&crate::windows_acl_snapshot::trusted_file_aces(file)?)
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn read_receipt(root: &Path) -> Result<(File, String), IdentityDenied> {
    // Exclusive handle fences concurrent registration/decommission and pins deletion.
    let file = OpenOptions::new()
        .read(true)
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root.join(RECEIPT))
        .map_err(|_| IdentityDenied)?;
    verify_receipt_file(&file)?;
    let mut data = String::new();
    (&file)
        .take(33)
        .read_to_string(&mut data)
        .map_err(|_| IdentityDenied)?;
    if !valid_instance(&data) {
        return Err(IdentityDenied);
    }
    Ok((file, data))
}
fn create_receipt(root: &Path, instance: &str) -> Result<File, IdentityDenied> {
    let descriptor = Descriptor::parse(RECEIPT_ACL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let path: Vec<u16> = root
        .join(RECEIPT)
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(IdentityDenied);
    }
    let mut file = unsafe { File::from_raw_handle(raw) };
    file.write_all(instance.as_bytes())
        .map_err(|_| IdentityDenied)?;
    file.sync_all().map_err(|_| IdentityDenied)?;
    verify_receipt_file(&file)?;
    Ok(file)
}

const COMMISSION_MUTEX: &str = r"Global\RDC-InteractionCommission-v1";
struct CommissionLock(std::os::windows::io::OwnedHandle);
impl CommissionLock {
    fn acquire() -> Result<Self, IdentityDenied> {
        Self::acquire_named(COMMISSION_MUTEX)
    }

    /// A separate administrative mutex can fence long-running admission
    /// without blocking the emergency STOP path on the short commission lock.
    fn acquire_named(name: &str) -> Result<Self, IdentityDenied> {
        use windows_sys::Win32::{
            Foundation::{GetLastError, ERROR_ALREADY_EXISTS},
            System::Threading::CreateMutexW,
        };
        let descriptor = Descriptor::parse("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let raw = unsafe { CreateMutexW(&attributes, 1, wide(name).as_ptr()) };
        let code = unsafe { GetLastError() };
        if raw.is_null() {
            return Err(IdentityDenied);
        }
        let handle = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) };
        if code == ERROR_ALREADY_EXISTS {
            return Err(IdentityDenied);
        }
        Ok(Self(handle))
    }
}
impl Drop for CommissionLock {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::System::Threading::ReleaseMutex(self.0.as_raw_handle()) };
    }
}

// A continuous SCM database subscription avoids polling DeleteService.
// The event remains live until Unsubscribe returns, which Microsoft documents
// as waiting for all in-process callbacks to finish.
struct DatabaseChanges {
    manager: windows_sys::Win32::System::Services::SC_HANDLE,
    event: std::os::windows::io::OwnedHandle,
    subscription: windows_sys::Win32::System::Services::PSC_NOTIFICATION_REGISTRATION,
}
unsafe extern "system" fn database_changed(_: u32, context: *const c_void) {
    // Context is the retained auto-reset event handle, never a Rust pointer
    // to movable or borrowed state. Callback performs no SCM RPC or wait.
    unsafe { windows_sys::Win32::System::Threading::SetEvent(context.cast_mut()) };
}
impl DatabaseChanges {
    fn subscribe() -> Result<Self, IdentityDenied> {
        use windows_sys::Win32::System::{
            Services::{
                CloseServiceHandle, OpenSCManagerW, SubscribeServiceChangeNotifications,
                SC_EVENT_DATABASE_CHANGE, SC_MANAGER_ENUMERATE_SERVICE,
            },
            Threading::CreateEventW,
        };
        let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if event.is_null() {
            return Err(IdentityDenied);
        }
        let event = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(event) };
        let manager =
            unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
        if manager.is_null() {
            return Err(IdentityDenied);
        }
        let mut subscription = 0;
        let status = unsafe {
            SubscribeServiceChangeNotifications(
                manager,
                SC_EVENT_DATABASE_CHANGE,
                Some(database_changed),
                event.as_raw_handle().cast_const(),
                &mut subscription,
            )
        };
        if status != 0 || subscription == 0 {
            unsafe { CloseServiceHandle(manager) };
            return Err(IdentityDenied);
        }
        Ok(Self {
            manager,
            event,
            subscription,
        })
    }
}
impl Drop for DatabaseChanges {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, UnsubscribeServiceChangeNotifications,
        };
        unsafe {
            UnsubscribeServiceChangeNotifications(self.subscription);
            CloseServiceHandle(self.manager);
        }
    }
}
fn services_gone(
    manager: &ServiceManager,
    plan: &RegistrationPlan,
) -> Result<bool, IdentityDenied> {
    use windows_sys::Win32::Foundation::ERROR_SERVICE_MARKED_FOR_DELETE;
    for name in [&plan.launcher.name, &plan.host.name] {
        match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
            Ok(_) => return Ok(false),
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) =>
            {
                return Ok(false)
            }
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {}
            Err(_) => return Err(IdentityDenied),
        }
    }
    Ok(true)
}
fn await_absent_with(
    manager: &ServiceManager,
    plan: &RegistrationPlan,
    before_wait: impl FnOnce(),
) -> Result<(), IdentityDenied> {
    use std::time::{Duration, Instant};
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};
    let changes = DatabaseChanges::subscribe()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    if services_gone(manager, plan)? {
        return Ok(());
    }
    before_wait();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(IdentityDenied)?;
        let millis = remaining.as_millis().clamp(1, 15_000) as u32;
        if unsafe { WaitForSingleObject(changes.event.as_raw_handle(), millis) } != WAIT_OBJECT_0 {
            // No periodic recheck, and no success inferred from a timeout.
            return Err(IdentityDenied);
        }
        if services_gone(manager, plan)? {
            return Ok(());
        }
    }
}
fn await_absent(manager: &ServiceManager, plan: &RegistrationPlan) -> Result<(), IdentityDenied> {
    await_absent_with(manager, plan, || {})
}

fn random_instance() -> Result<String, IdentityDenied> {
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    let mut bytes = [0u8; 16];
    if unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(IdentityDenied);
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn fixed_root() -> Result<PathBuf, IdentityDenied> {
    let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
    let folder = image.parent().ok_or(IdentityDenied)?;
    let root = folder.parent().ok_or(IdentityDenied)?;
    // Resolve the machine's Program Files through Windows, not caller environment.
    use windows_sys::Win32::UI::Shell::{
        SHGetFolderPathW, CSIDL_PROGRAM_FILES, SHGFP_TYPE_CURRENT,
    };
    let mut path = [0u16; 260];
    if unsafe {
        SHGetFolderPathW(
            ptr::null_mut(),
            CSIDL_PROGRAM_FILES as i32,
            ptr::null_mut(),
            SHGFP_TYPE_CURRENT as u32,
            path.as_mut_ptr(),
        )
    } != 0
    {
        return Err(IdentityDenied);
    }
    let len = path
        .iter()
        .position(|&c| c == 0)
        .filter(|&n| n > 0)
        .ok_or(IdentityDenied)?;
    let program_files = PathBuf::from(OsString::from_wide(&path[..len]));
    if image.file_name() != Some(OsStr::new("RDesktopCommander.InteractionCommission.exe"))
        || folder.file_name() != Some(OsStr::new("interaction-commission"))
        || root.parent() != Some(program_files.as_path())
        || !matches!(
            root.file_name().and_then(OsStr::to_str),
            Some("RDesktopCommander" | "RDesktopCommander Managed Candidate")
        )
        || fs::symlink_metadata(&program_files)
            .map_err(|_| IdentityDenied)?
            .file_attributes()
            & FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    {
        return Err(IdentityDenied);
    }
    Ok(root.to_owned())
}
fn stopped_owned(
    manager: &ServiceManager,
    plan: &RegistrationPlan,
) -> Result<OwnedPair, IdentityDenied> {
    let pair = OwnedPair {
        host: open_existing(manager, &plan.host.name)?,
        launcher: open_existing(manager, &plan.launcher.name)?,
    };
    // Validate every existing object before changing any of them. The
    // random receipt is bound at CreateService, not added afterward.
    for (definition, service) in [(&plan.host, &pair.host), (&plan.launcher, &pair.launcher)] {
        if let Some(service) = service {
            definition.verify_identity(service)?;
            if service
                .query_status()
                .map_err(|_| IdentityDenied)?
                .current_state
                != ServiceState::Stopped
            {
                return Err(IdentityDenied);
            }
        }
    }
    Ok(pair)
}

/// Fixed diagnostic codes: never include a path, SID, key, or raw OS error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommissionFailure {
    Busy,
    Installation,
    Policy,
    WorkerCustody,
    OperatorCustody,
    HostPayload,
    HostEnrollment,
    ReceiptConflict,
    ServiceCollisionOrUnavailable,
    ReceiptWrite,
    HostCustodyOrRollback,
    RegistrationOrRollback,
}
impl CommissionFailure {
    pub fn code(self) -> &'static str {
        match self {
            Self::Busy => "E_INTERACTION_COMMISSION_BUSY",
            Self::Installation => "E_INTERACTION_INSTALLATION_UNVERIFIED",
            Self::Policy => "E_INTERACTION_POLICY_OR_ROOT_CUSTODY",
            Self::WorkerCustody => "E_INTERACTION_WORKER_CUSTODY",
            Self::OperatorCustody => "E_INTERACTION_OPERATOR_CUSTODY",
            Self::HostPayload => "E_INTERACTION_HOST_PAYLOAD_MISSING_OR_INVALID",
            Self::HostEnrollment => "E_INTERACTION_HOST_ENROLLMENT_MISSING_OR_INVALID",
            Self::ReceiptConflict => "E_INTERACTION_RECEIPT_CONFLICT_OR_UNVERIFIED",
            Self::ServiceCollisionOrUnavailable => "E_INTERACTION_SCM_COLLISION_OR_UNAVAILABLE",
            Self::ReceiptWrite => "E_INTERACTION_RECEIPT_WRITE_UNCONFIRMED",
            Self::HostCustodyOrRollback => "E_INTERACTION_HOST_CUSTODY_OR_ROLLBACK",
            Self::RegistrationOrRollback => "E_INTERACTION_REGISTRATION_OR_ROLLBACK",
        }
    }
}

struct PreparedRegistration {
    root: PathBuf,
    policy: OperatorPolicy,
    _payloads: [File; 5],
    manager: ServiceManager,
    instance: String,
    plan: RegistrationPlan,
    // Drop the commissioning lock after all retained handles.
    _lock: CommissionLock,
}
impl PreparedRegistration {
    fn load() -> Result<Self, CommissionFailure> {
        use crate::windows_issued_client::CrossSessionInteractionWorker;
        use CommissionFailure as F;
        let lock = CommissionLock::acquire().map_err(|_| F::Busy)?;
        let root = fixed_root().map_err(|_| F::Installation)?;
        let policy =
            OperatorPolicy::load_at_image(&root.join("RDesktopCommander.InteractionLauncher.exe"))
                .map_err(|_| F::Policy)?;
        identity::validate_existing_policy(policy.operator_sid(), policy.worker_sid())
            .map_err(|_| F::Policy)?;
        let worker_dir = root.join("interaction-worker");
        let operator_dir = root.join("interaction-operator");
        let worker_dir_pin =
            CrossSessionInteractionWorker::open_payload(&worker_dir, true, policy.worker_sid())
                .map_err(|_| F::WorkerCustody)?;
        let worker = CrossSessionInteractionWorker::open_payload(
            &worker_dir.join("RDesktopCommander.InteractionWorker.exe"),
            false,
            policy.worker_sid(),
        )
        .map_err(|_| F::WorkerCustody)?;
        let operator_dir_pin =
            CrossSessionInteractionWorker::open_payload(&operator_dir, true, policy.operator_sid())
                .map_err(|_| F::OperatorCustody)?;
        let operator = CrossSessionInteractionWorker::open_payload(
            &operator_dir.join("RDesktopCommander.InteractionOperator.exe"),
            false,
            policy.operator_sid(),
        )
        .map_err(|_| F::OperatorCustody)?;
        let issued_operator = CrossSessionInteractionWorker::open_payload(
            &operator_dir.join("RDesktopCommander.IssuedInteractionOperator.exe"),
            false,
            policy.operator_sid(),
        )
        .map_err(|_| F::OperatorCustody)?;
        HostPayload::check_required_layout(&root.join("interaction-host")).map_err(|error| {
            match error {
                HostLayoutFailure::Payload => F::HostPayload,
                HostLayoutFailure::Enrollment => F::HostEnrollment,
            }
        })?;
        host_custody_inventory(&root.join("interaction-host")).map_err(|_| F::HostEnrollment)?;
        // Missing, structurally invalid or unexpected enrollment material is
        // rejected before a receipt or service record is created. This check
        // confers no authority.
        match fs::symlink_metadata(root.join(RECEIPT)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(F::ReceiptConflict),
        }
        let manager = manager().map_err(|_| F::ServiceCollisionOrUnavailable)?;
        let instance = random_instance().map_err(|_| F::Installation)?;
        let plan = RegistrationPlan::fixed(&root, &instance).map_err(|_| F::Installation)?;
        ensure_absent(&manager, &plan).map_err(|_| F::ServiceCollisionOrUnavailable)?;
        // A fresh registration may only grant the host service SID from
        // exact administrator/SYSTEM-only custody. A pre-enrolled SID
        // without its ownership receipt is a collision, never adopted.
        HostCustodyTransition::prepare(plan.host.image.parent().ok_or(F::HostEnrollment)?, None)
            .map_err(|_| F::HostEnrollment)?;
        Ok(Self {
            _lock: lock,
            root,
            policy,
            _payloads: [
                worker_dir_pin,
                worker,
                operator_dir_pin,
                operator,
                issued_operator,
            ],
            manager,
            instance,
            plan,
        })
    }
}

/// Check only prerequisites that can be established before SCM registration.
/// Success is not host ACL verification, TLS enrollment, or session admission.
pub fn check_prepared_installation() -> Result<(), CommissionFailure> {
    PreparedRegistration::load().map(|_| ())
}

/// Verify actual installed TLS material under pinned administrator-only
/// custody before SCM registration. This read-only gate starts neither a
/// listener nor an interaction worker; ordinary `check` remains structural.
pub fn verify_prepared_enrollment() -> Result<(), CommissionFailure> {
    use CommissionFailure as F;
    let prepared = PreparedRegistration::load()?;
    let host = prepared.plan.host.image.parent().ok_or(F::HostEnrollment)?;
    enrollment::verify_installed_at(host).map_err(|_| F::HostEnrollment)
}

pub fn register_prepared_services() -> Result<(), CommissionFailure> {
    use CommissionFailure as F;
    let prepared = PreparedRegistration::load()?;
    let _receipt =
        create_receipt(&prepared.root, &prepared.instance).map_err(|_| F::ReceiptWrite)?;
    // Retain both ACL transition handles and the exact host payload until
    // the service pair has been committed or safely rolled back.
    let mut state = (F::RegistrationOrRollback, None, None);
    let result = register_pair_transaction(
        &prepared.manager,
        &prepared.plan,
        &mut state,
        |state| {
            state.0 = F::HostCustodyOrRollback;
            let host = windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?;
            let root = prepared.plan.host.image.parent().ok_or(IdentityDenied)?;
            state.1 = Some(HostCustodyTransition::prepare(root, Some(&host))?);
            state.1.as_ref().ok_or(IdentityDenied)?.grant()?;
            state.2 = Some(HostPayload::load_at_image(
                &prepared.plan.host.image,
                &host,
                |_, _| Ok(()),
            )?);
            let operator = sid_string(prepared.policy.operator_sid())?;
            let worker = sid_string(prepared.policy.worker_sid())?;
            let host = sid_string(&host)?;
            state.0 = F::RegistrationOrRollback;
            Ok(format!(
                "{ADMIN_SERVICE_ACL}(A;;LC;;;{host})(A;;LC;;;{worker})(A;;LC;;;{operator})"
            ))
        },
        |state| {
            state.2.take();
            if let Some(custody) = &state.1 {
                if custody.restore().is_err() {
                    state.0 = F::HostCustodyOrRollback;
                    return Err(IdentityDenied);
                }
            }
            Ok(())
        },
    );
    // The ownership receipt stays on disk until confirmed recovery.
    result.map_err(|_| state.0)
}

/// Remove only the exact receipt-owned, stopped services. Running or pending
/// services are refused; the admin must revoke and stop them through SCM
/// before removal. An incomplete removal preserves the receipt.
pub fn remove_stopped_services() -> Result<(), IdentityDenied> {
    let _lock = CommissionLock::acquire()?;
    let root = fixed_root()?;
    let _root =
        OperatorPolicy::load_at_image(&root.join("RDesktopCommander.InteractionLauncher.exe"))?;
    let (receipt, instance) = read_receipt(&root)?;
    let manager = manager()?;
    let plan = RegistrationPlan::fixed(&root, &instance)?;
    let mut pair = stopped_owned(&manager, &plan)?;
    // Fence fresh SCM starts before removing the restricted host's read
    // access. If the receipt survives a partial retirement, re-entry accepts
    // only an exact mixture of admin-only and the same host SID ACLs.
    for service in [&pair.launcher, &pair.host].into_iter().flatten() {
        start_type(service, ServiceStartType::Disabled)?;
        if service
            .query_status()
            .map_err(|_| IdentityDenied)?
            .current_state
            != ServiceState::Stopped
        {
            return Err(IdentityDenied);
        }
    }
    let host_sid = if pair.host.is_some() {
        Some(windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?)
    } else {
        None
    };
    let custody = HostCustodyTransition::prepare(
        plan.host.image.parent().ok_or(IdentityDenied)?,
        host_sid.as_deref(),
    )?;
    custody.retire()?;
    pair.rollback()?;
    await_absent(&manager, &plan)?;
    delete_receipt(receipt)
}
fn delete_receipt(receipt: File) -> Result<(), IdentityDenied> {
    // Delete the same exclusively retained file, never a reopened pathname.
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            receipt.as_raw_handle(),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of_val(&disposition) as u32,
        )
    } == 0
    {
        return Err(IdentityDenied);
    }
    drop(receipt);
    Ok(())
}
#[cfg(test)]
pub(super) fn test_host_custody_lifecycle(plan: &RegistrationPlan) -> Result<(), IdentityDenied> {
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let root = plan.host.image.parent().ok_or(IdentityDenied)?;
    let admin = Descriptor::parse(RECEIPT_ACL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: admin.0,
        bInheritHandle: 0,
    };
    for dir in ["", "dist", "pki", "runtime"] {
        let path: Vec<u16> = root
            .join(dir)
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
            return Err(IdentityDenied);
        }
    }
    for name in [
        "RDesktopCommander.InteractionHost.exe",
        "dist/interaction-host.bundle.mjs",
        "runtime/node.exe",
        "pki/ca.pem",
        "pki/host.pem",
        "pki/server.pem",
        "pki/server.key",
        "pki/port.txt",
    ] {
        let path: Vec<u16> = root
            .join(name)
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let raw = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(IdentityDenied);
        }
        let mut file = unsafe { File::from_raw_handle(raw) };
        let bytes: &[u8] = if name == "pki/port.txt" {
            b"44321"
        } else {
            b"fixture"
        };
        file.write_all(bytes).map_err(|_| IdentityDenied)?;
        file.sync_all().map_err(|_| IdentityDenied)?;
    }

    let manager = manager()?;
    // Before a service exists, every object is independently admin-only.
    HostCustodyTransition::prepare(root, None)?.verify(&admin)?;
    // Inject a failure after actual ACL mutation. Restoration must happen
    // while the exact disabled service still exists, not after its deletion.
    let mut failed_custody = None;
    let mut restored_before_delete = false;
    let failure = register_pair_transaction(
        &manager,
        plan,
        &mut failed_custody,
        |state| {
            let sid = windows_token::test_custody_service_sid(&plan.host.name)
                .map_err(|_| IdentityDenied)?;
            *state = Some(HostCustodyTransition::prepare(root, Some(&sid))?);
            state.as_ref().ok_or(IdentityDenied)?.grant()?;
            Err(IdentityDenied)
        },
        |state| {
            let service = open_existing(&manager, &plan.host.name)?.ok_or(IdentityDenied)?;
            plan.host
                .verify(&service, ServiceStartType::Disabled, ADMIN_SERVICE_ACL)?;
            state.as_ref().ok_or(IdentityDenied)?.restore()?;
            state.as_ref().ok_or(IdentityDenied)?.verify(&admin)?;
            restored_before_delete = true;
            Ok(())
        },
    );
    if failure.is_ok() || !restored_before_delete {
        return Err(IdentityDenied);
    }
    drop(failed_custody);
    await_absent(&manager, plan)?;
    HostCustodyTransition::prepare(root, None)?.verify(&admin)?;

    let mut custody = None;
    let registration = register_pair_transaction(
        &manager,
        plan,
        &mut custody,
        |state| {
            let sid = windows_token::test_custody_service_sid(&plan.host.name)
                .map_err(|_| IdentityDenied)?;
            *state = Some(HostCustodyTransition::prepare(root, Some(&sid))?);
            let change = state.as_ref().ok_or(IdentityDenied)?;
            // Exercise restoration of a partially applied transaction.
            let host = change.host.as_ref().ok_or(IdentityDenied)?;
            set_file_dacl(&change.objects[0].0, host)?;
            change.restore()?;
            change.verify(&admin)?;
            // Verify the same handle-level policy used by the production host.
            change.grant()?;
            for (path, directory) in host_custody_inventory(root)? {
                crate::windows_issued_client::CrossSessionInteractionWorker::open_payload(
                    &path, directory, &sid,
                )?;
            }
            Ok(ADMIN_SERVICE_ACL.into())
        },
        |state| {
            if let Some(change) = state {
                change.restore()?;
            }
            Ok(())
        },
    );
    if registration.is_err() {
        await_absent(&manager, plan)?;
        return Err(IdentityDenied);
    }
    let mut pair = stopped_owned(&manager, plan)?;
    let checks = (|| {
        for service in [&pair.launcher, &pair.host].into_iter().flatten() {
            start_type(service, ServiceStartType::Disabled)?;
            if service
                .query_status()
                .map_err(|_| IdentityDenied)?
                .current_state
                != ServiceState::Stopped
            {
                return Err(IdentityDenied);
            }
        }
        let change = custody.as_ref().ok_or(IdentityDenied)?;
        change.verify(change.host.as_ref().ok_or(IdentityDenied)?)?;
        change.retire()?;
        change.verify(&admin)?;
        Ok(())
    })();
    if let Some(change) = custody {
        change.retire()?;
    }
    pair.rollback()?;
    await_absent(&manager, plan)?;
    HostCustodyTransition::prepare(root, None)?.verify(&admin)?;
    checks
}

#[cfg(test)]
pub(super) fn test_registration_plan(
    root: &Path,
    instance: &str,
    launcher: &str,
    host: &str,
) -> RegistrationPlan {
    RegistrationPlan::for_names(root, instance, launcher, host)
}
#[cfg(test)]
pub(super) fn test_register_and_remove(
    plan: &RegistrationPlan,
    inject_failure: bool,
) -> Result<(), IdentityDenied> {
    let manager = manager()?;
    let mut reached_preparation = false;
    let result = register_pair(&manager, plan, || {
        reached_preparation = true;
        if inject_failure {
            Err(IdentityDenied)
        } else {
            Ok((ADMIN_SERVICE_ACL.into(), ()))
        }
    });
    if inject_failure {
        if result.is_ok() || !reached_preparation {
            return Err(IdentityDenied);
        }
        return await_absent(&manager, plan);
    }
    result?;
    let mut pair = stopped_owned(&manager, plan)?;
    let foreign = RegistrationPlan::for_names(
        plan.launcher.image.parent().ok_or(IdentityDenied)?,
        "fedcba9876543210fedcba9876543210",
        &plan.launcher.name,
        &plan.host.name,
    );
    let checks = (|| {
        // A different receipt must not adopt or remove the existing pair.
        if stopped_owned(&manager, &foreign).is_ok()
            || register_pair(&manager, plan, || Ok((ADMIN_SERVICE_ACL.into(), ()))).is_ok()
        {
            return Err(IdentityDenied);
        }
        plan.host.verify(
            pair.host.as_ref().ok_or(IdentityDenied)?,
            ServiceStartType::OnDemand,
            ADMIN_SERVICE_ACL,
        )?;
        plan.launcher.verify(
            pair.launcher.as_ref().ok_or(IdentityDenied)?,
            ServiceStartType::OnDemand,
            ADMIN_SERVICE_ACL,
        )?;
        // A different instance receipt cannot disable either exact SCM record.
        if quiescence::quiesce_pair(&manager, &foreign, ADMIN_SERVICE_ACL).is_ok() {
            return Err(IdentityDenied);
        }
        plan.launcher.verify(
            pair.launcher.as_ref().ok_or(IdentityDenied)?,
            ServiceStartType::OnDemand,
            ADMIN_SERVICE_ACL,
        )?;
        // The real Windows SCM transaction fences starts and proves both stopped.
        quiescence::quiesce_pair(&manager, plan, ADMIN_SERVICE_ACL)?;
        plan.launcher.verify(
            pair.launcher.as_ref().ok_or(IdentityDenied)?,
            ServiceStartType::Disabled,
            ADMIN_SERVICE_ACL,
        )?;
        plan.host.verify(
            pair.host.as_ref().ok_or(IdentityDenied)?,
            ServiceStartType::Disabled,
            ADMIN_SERVICE_ACL,
        )?;
        Ok(())
    })();
    // Cleanup on either assertion outcome, retaining the exact original handles.
    pair.rollback()?;
    await_absent(&manager, plan)?;
    checks
}

#[cfg(test)]
pub(super) fn test_receipt_lifecycle(root: &Path) -> Result<(), IdentityDenied> {
    let id = random_instance()?;
    let writer = create_receipt(root, &id)?;
    if read_receipt(root).is_ok() || create_receipt(root, &id).is_ok() {
        return Err(IdentityDenied);
    }
    drop(writer);
    let alias = root.join("receipt-alias");
    fs::hard_link(root.join(RECEIPT), &alias).map_err(|_| IdentityDenied)?;
    let refused = read_receipt(root).is_err();
    fs::remove_file(alias).map_err(|_| IdentityDenied)?;
    if !refused {
        return Err(IdentityDenied);
    }
    let (receipt, recorded) = read_receipt(root)?;
    if recorded != id || read_receipt(root).is_ok() {
        return Err(IdentityDenied);
    }
    // An exclusive Begin receipt must be released while awaiting consent:
    // the independent authorized STOP must be able to pin the same receipt
    // again, and its identity must remain unchanged.
    drop(receipt);
    let (stop_receipt, stop_recorded) = read_receipt(root)?;
    if stop_recorded != id {
        return Err(IdentityDenied);
    }
    delete_receipt(stop_receipt)?;
    if root.join(RECEIPT).exists() {
        return Err(IdentityDenied);
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn test_deferred_delete(plan: &RegistrationPlan) -> Result<(), IdentityDenied> {
    let manager = manager()?;
    ensure_absent(&manager, plan)?;
    let mut owned = OwnedPair::new();
    owned.host = Some(
        manager
            .create_service(&plan.host.info(), ServiceAccess::ALL_ACCESS)
            .map_err(|_| IdentityDenied)?,
    );
    let observed = manager
        .open_service(&plan.host.name, ServiceAccess::QUERY_STATUS)
        .map_err(|_| IdentityDenied)?;
    // The observer deliberately keeps the deleted SCM object alive.
    owned.rollback()?;
    if services_gone(&manager, plan)? {
        return Err(IdentityDenied);
    }
    let mut released = false;
    await_absent_with(&manager, plan, || {
        drop(observed);
        released = true;
    })?;
    if !released {
        return Err(IdentityDenied);
    }
    Ok(())
}
