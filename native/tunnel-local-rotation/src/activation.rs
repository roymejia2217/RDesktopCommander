//! Fixed installed split-principal enrollment transaction. Root authorization
//! is supplied by the local OS policy, not by any MCP route or user argument.
//! Packaged in unpublished candidates; release requires lifecycle acceptance.
use crate::linux::{
    inspect_managed_credential, recover_managed_credential, ManagedCredentialRotation,
    ManagedCredentialState,
};
use crate::linux::{read_private_file, retire_owned_credential, verified_parent};
use crate::rotation_evidence::{self, ProviderEvidence};
use crate::rotation_intent::{require_no_rotation, IntentStore, PriorIntent};
use crate::{
    prepare_root_enrollment, DesktopPrincipal, EnrollmentInput, RootPreparation, RotationDenied,
};
use rustix::fs::{self as osfs, AtFlags, Mode, OFlags};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

type Result<T> = std::result::Result<T, RotationDenied>;
const ROOT: &str = "/opt/r-desktop-commander";
const HELPER: &str = "/opt/r-desktop-commander/rdc-linux-enrollment";
const TUNNEL: &str = "rdc-split-tunnel.service";
const HEALTH: &str = "rdc-split-health.service";
const TIMER: &str = "rdc-split-health.timer";
const SOCKET: &str = "rdc-mcp-relay.socket";
const TEMPLATE: &str = "rdc-mcp-relay@.service";
const INSTANCE: &str = "rdc-mcp-relay@rdc-preflight.service";
const UNIT_DIR: &str = "/usr/lib/systemd/system";
const POLICY_DIR: &str = "/etc/systemd/system/rdc-mcp-relay@.service.d";
const POLICY: &str = "/etc/systemd/system/rdc-mcp-relay@.service.d/10-rdc-desktop.conf";
const SYSUSERS: &str = "/usr/lib/sysusers.d/rdc-tunnel-provider.conf";
const LEASE: &str = "/run/rdc-enrollment-operation.lock";
const PACKAGE_TRANSITION: &str = "/run/rdc-package-transition";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentOutcome {
    LocalServiceStartedRemoteUnverified,
    RequiresInspection,
}

fn root_file(path: &Path, executable: bool) -> Result<()> {
    let (directory, name) = verified_parent(path, 0)?;
    let file = File::from(
        osfs::openat(
            &directory,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let metadata = file.metadata().map_err(|_| RotationDenied)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || (executable && metadata.mode() & 0o111 == 0)
    {
        return Err(RotationDenied);
    }
    Ok(())
}

// Fixed-only diagnostics; never print credentials, command stderr or user-controlled unit contents.
fn stage<T>(result: Result<T>, code: &'static str) -> Result<T> {
    result.inspect_err(|_| eprintln!("rdc_lifecycle_stage={code}"))
}

fn installed_preflight() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0
        || rustix::process::getuid().as_raw() != 0
        || std::env::current_exe().map_err(|_| RotationDenied)? != Path::new(HELPER)
    {
        return stage(Err(RotationDenied), "installed_identity");
    }
    installed_package_custody()
}

fn installed_package_custody() -> Result<()> {
    for (executable, code) in [
        (HELPER, "helper_custody"),
        (&format!("{ROOT}/runtime/node"), "runtime_custody"),
        (
            &format!("{ROOT}/tools/tunnel-client/tunnel-client"),
            "client_custody",
        ),
    ] {
        stage(root_file(Path::new(executable), true), code)?;
    }
    for (file, code) in [
        (format!("{ROOT}/dist/index.js"), "server_custody"),
        (
            format!("{ROOT}/dist/platform/linux/tunnel-mcp-relay.js"),
            "relay_custody",
        ),
        (
            format!("{ROOT}/dist/platform/linux/tunnel-split-health.js"),
            "health_code_custody",
        ),
        (format!("{UNIT_DIR}/{HEALTH}"), "health_service_custody"),
        (format!("{UNIT_DIR}/{TIMER}"), "health_timer_custody"),
        (format!("{UNIT_DIR}/{TUNNEL}"), "tunnel_service_custody"),
        (format!("{UNIT_DIR}/{SOCKET}"), "relay_socket_custody"),
        (format!("{UNIT_DIR}/{TEMPLATE}"), "relay_template_custody"),
        (SYSUSERS.to_owned(), "provider_definition_custody"),
    ] {
        stage(root_file(Path::new(&file), false), code)?;
    }
    Ok(())
}

fn manager_lease() -> Result<File> {
    let (directory, name) = verified_parent(Path::new(LEASE), 0)?;
    let file = File::from(
        osfs::openat(
            &directory,
            name.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| RotationDenied)?,
    );
    let metadata = file.metadata().map_err(|_| RotationDenied)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(RotationDenied);
    }
    osfs::flock(&file, osfs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| RotationDenied)?;
    // Preserve exclusion in fixed child commands if the helper dies.
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).map_err(|_| RotationDenied)?;
    Ok(file)
}

fn command(executable: &str, args: &[&str], time: &str) -> Result<String> {
    let output = Command::new("/usr/bin/timeout")
        .args(["--signal=TERM", "--kill-after=2s", time, executable])
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| RotationDenied)?;
    if !output.status.success() || output.stdout.len() > 16384 {
        return Err(RotationDenied);
    }
    String::from_utf8(output.stdout).map_err(|_| RotationDenied)
}
fn systemctl(args: &[&str]) -> Result<String> {
    let mut fixed = vec!["--job-mode=fail"];
    fixed.extend_from_slice(args);
    command("/usr/bin/systemctl", &fixed, "45s")
}

fn unit_facts(unit: &str) -> Result<String> {
    systemctl(&[
        "show",
        unit,
        "--property=FragmentPath",
        "--property=DropInPaths",
        "--property=LoadState",
        "--property=ActiveState",
        "--property=UnitFileState",
        "--all",
        "--no-pager",
    ])
}

fn verify_loaded(
    facts: &str,
    fragment: &str,
    dropins: &str,
    active: &str,
    file_state: Option<&str>,
) -> Result<()> {
    let expected_fragment = format!("FragmentPath={fragment}");
    let expected_dropins = format!("DropInPaths={dropins}");
    let expected_active = format!("ActiveState={active}");
    let lines: Vec<_> = facts.lines().collect();
    let unit_state: Vec<_> = lines
        .iter()
        .filter(|line| line.starts_with("UnitFileState="))
        .collect();
    if lines.len() != 5
        || unit_state.len() != 1
        || !lines.contains(&"LoadState=loaded")
        || !lines.contains(&expected_fragment.as_str())
        || !lines.contains(&expected_dropins.as_str())
        || !lines.contains(&expected_active.as_str())
        || file_state
            .is_some_and(|value| **unit_state.first().unwrap() != format!("UnitFileState={value}"))
    {
        return Err(RotationDenied);
    }
    Ok(())
}

fn verify_health_idle() -> Result<()> {
    for unit in [HEALTH, TIMER] {
        verify_loaded(
            &unit_facts(unit)?,
            &format!("{UNIT_DIR}/{unit}"),
            "",
            "inactive",
            None,
        )?;
    }
    Ok(())
}

fn verify_idle_units() -> Result<()> {
    verify_health_idle()?;
    verify_loaded(
        &unit_facts(TUNNEL)?,
        &format!("{UNIT_DIR}/{TUNNEL}"),
        "",
        "inactive",
        Some("disabled"),
    )?;
    verify_loaded(
        &unit_facts(SOCKET)?,
        &format!("{UNIT_DIR}/{SOCKET}"),
        "",
        "inactive",
        Some("disabled"),
    )?;
    verify_loaded(
        &unit_facts(INSTANCE)?,
        &format!("{UNIT_DIR}/{TEMPLATE}"),
        "",
        "inactive",
        None,
    )?;
    Ok(())
}

fn path_absent(path: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(RotationDenied),
    }
}

fn publish_desktop_policy(principal: DesktopPrincipal) -> Result<()> {
    let (parent, name) = verified_parent(Path::new(POLICY_DIR), 0)?;
    osfs::mkdirat(&parent, name.as_str(), Mode::RUSR | Mode::WUSR | Mode::XUSR)
        .map_err(|_| RotationDenied)?;
    let directory = File::from(
        osfs::openat(
            &parent,
            name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let mut file = File::from(
        osfs::openat(
            &directory,
            "10-rdc-desktop.conf",
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| RotationDenied)?,
    );
    file.write_all(principal.socket_policy().as_bytes())
        .map_err(|_| RotationDenied)?;
    osfs::fchmod(&file, Mode::from_bits_truncate(0o644)).map_err(|_| RotationDenied)?;
    file.sync_all().map_err(|_| RotationDenied)?;
    osfs::fchmod(&directory, Mode::from_bits_truncate(0o755)).map_err(|_| RotationDenied)?;
    directory.sync_all().map_err(|_| RotationDenied)?;
    parent.sync_all().map_err(|_| RotationDenied)?;
    root_file(Path::new(POLICY), false)
}

fn provider_identity(desktop: DesktopPrincipal) -> Result<u32> {
    let passwd = command("/usr/bin/getent", &["passwd", "rdc-tunnel-provider"], "5s")?;
    let line = passwd.strip_suffix('\n').ok_or(RotationDenied)?;
    let fields: Vec<_> = line.split(':').collect();
    if fields.len() != 7
        || line.contains('\n')
        || line.contains('\r')
        || fields[0] != "rdc-tunnel-provider"
        || fields[5] != "/var/lib/rdc-split-tunnel"
        || fields[6] != "/usr/sbin/nologin"
    {
        return Err(RotationDenied);
    }
    let uid: u32 = fields[2].parse().map_err(|_| RotationDenied)?;
    let gid: u32 = fields[3].parse().map_err(|_| RotationDenied)?;
    if uid == 0 || gid == 0 || uid == desktop.uid() {
        return Err(RotationDenied);
    }
    let desktop_groups = command("/usr/bin/id", &["-G", &desktop.uid().to_string()], "5s")?;
    let groups = desktop_groups
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| RotationDenied)?;
    if groups.is_empty() || groups.contains(&gid) {
        return Err(RotationDenied);
    }
    let group = command("/usr/bin/getent", &["group", "rdc-tunnel-provider"], "5s")?;
    let group_fields: Vec<_> = group
        .strip_suffix('\n')
        .ok_or(RotationDenied)?
        .split(':')
        .collect();
    if group_fields.len() != 4
        || group_fields[0] != "rdc-tunnel-provider"
        || group_fields[2].parse::<u32>().ok() != Some(gid)
        || !group_fields[3].is_empty()
    {
        return Err(RotationDenied);
    }
    Ok(uid)
}

/// Read-only installed authorization check before the operator sends a key.
pub fn check_installed_enrollment_authority() -> Result<()> {
    installed_preflight()?;
    DesktopPrincipal::from_pkexec()?;
    Ok(())
}

/// Root-only installed backend. Do not expose this operation via MCP.
/// Any uncertain mutation is preserved for status/authorized recovery rather
/// than blindly retrying or claiming that a remote connector is available.
pub fn enroll_installed(input: EnrollmentInput) -> Result<EnrollmentOutcome> {
    installed_preflight()?;
    let principal = DesktopPrincipal::from_pkexec()?;
    let _lease = manager_lease()?;
    path_absent(PACKAGE_TRANSITION)?;
    path_absent(POLICY_DIR)?;
    path_absent("/etc/rdc/tunnel")?;
    systemctl(&["daemon-reload"])?;
    verify_idle_units()?;
    // After provider account provisioning begins, any failure requires
    // inspection. It is not a no-effect denial.
    let result = (|| {
        command("/usr/bin/systemd-sysusers", &[SYSUSERS], "15s")?;
        provider_identity(principal)?;
        if prepare_root_enrollment(input)? != RootPreparation::DurableProviderUnverified {
            return Err(RotationDenied);
        }
        publish_desktop_policy(principal)?;
        systemctl(&["daemon-reload"])?;
        verify_loaded(
            &unit_facts(INSTANCE)?,
            &format!("{UNIT_DIR}/{TEMPLATE}"),
            POLICY,
            "inactive",
            None,
        )?;
        verify_loaded(
            &unit_facts(TUNNEL)?,
            &format!("{UNIT_DIR}/{TUNNEL}"),
            "",
            "inactive",
            Some("disabled"),
        )?;
        verify_loaded(
            &unit_facts(SOCKET)?,
            &format!("{UNIT_DIR}/{SOCKET}"),
            "",
            "inactive",
            Some("disabled"),
        )?;
        systemctl(&["enable", "--now", TUNNEL])?;
        verify_loaded(
            &unit_facts(TUNNEL)?,
            &format!("{UNIT_DIR}/{TUNNEL}"),
            "",
            "active",
            Some("enabled"),
        )?;
        verify_loaded(
            &unit_facts(SOCKET)?,
            &format!("{UNIT_DIR}/{SOCKET}"),
            "",
            "active",
            Some("disabled"),
        )?;
        Ok(())
    })();
    Ok(if result.is_ok() {
        EnrollmentOutcome::LocalServiceStartedRemoteUnverified
    } else {
        EnrollmentOutcome::RequiresInspection
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceOutcome {
    Completed,
    RequiresInspection,
}

fn service_action_allowed(action: ServiceAction, active: &str, enabled: &str) -> bool {
    match (active, enabled) {
        ("inactive" | "failed", "enabled" | "disabled") => action != ServiceAction::Restart,
        ("active", "enabled") => action != ServiceAction::Start,
        _ => false,
    }
}

fn parse_service_invocation(output: &str) -> Result<String> {
    let id = output.strip_suffix('\n').ok_or(RotationDenied)?;
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || id.bytes().all(|b| b == b'0')
    {
        return Err(RotationDenied);
    }
    Ok(id.to_owned())
}

fn service_invocation() -> Result<String> {
    parse_service_invocation(&systemctl(&[
        "show",
        TUNNEL,
        "--property=InvocationID",
        "--value",
        "--no-pager",
    ])?)
}

fn registered_unit(
    unit: &str,
    fragment: &str,
    dropins: &str,
    allowed_active: &[&str],
    allowed_enabled: Option<&[&str]>,
) -> Result<(String, String)> {
    let facts = unit_facts(unit)?;
    let active = facts
        .lines()
        .find_map(|s| s.strip_prefix("ActiveState="))
        .ok_or(RotationDenied)?;
    let enabled = facts
        .lines()
        .find_map(|s| s.strip_prefix("UnitFileState="))
        .ok_or(RotationDenied)?;
    if !allowed_active.contains(&active)
        || allowed_enabled.is_some_and(|states| !states.contains(&enabled))
    {
        return Err(RotationDenied);
    }
    verify_loaded(&facts, fragment, dropins, active, Some(enabled))?;
    Ok((active.to_owned(), enabled.to_owned()))
}

fn verify_enrolled_operator(principal: DesktopPrincipal) -> Result<u32> {
    root_file(Path::new(POLICY), false)?;
    if std::fs::read_to_string(POLICY).map_err(|_| RotationDenied)? != principal.socket_policy() {
        return Err(RotationDenied);
    }
    root_file(
        Path::new("/etc/rdc/tunnel/profiles/rdc-managed.yaml"),
        false,
    )?;
    let (parent, name) = verified_parent(
        Path::new("/etc/rdc/tunnel/private/control-plane-api-key"),
        0,
    )?;
    if parent.metadata().map_err(|_| RotationDenied)?.mode() & 0o777 != 0o700 {
        return Err(RotationDenied);
    }
    // Metadata only. The provider credential is never returned or read here.
    read_private_file(&parent, &name, 0)?;
    provider_identity(principal)
}

/// Fixed installed operation under the same local Polkit and exclusive manager
/// lease as enrollment/removal. Disabled systemd registration is durable stop
/// intent; no configuration is removed. Failure after dispatch is uncertain.
pub fn control_installed(action: ServiceAction) -> Result<ServiceOutcome> {
    installed_preflight()?;
    let principal = DesktopPrincipal::from_pkexec()?;
    let _lease = manager_lease()?;
    path_absent(PACKAGE_TRANSITION)?;
    require_no_rotation()?;
    verify_enrolled_operator(principal)?;
    let (active, enabled) = registered_unit(
        TUNNEL,
        &format!("{UNIT_DIR}/{TUNNEL}"),
        "",
        &["active", "inactive", "failed"],
        Some(&["enabled", "disabled"]),
    )?;
    if !service_action_allowed(action, &active, &enabled) {
        return Err(RotationDenied);
    }
    registered_unit(
        SOCKET,
        &format!("{UNIT_DIR}/{SOCKET}"),
        "",
        &["active", "inactive"],
        Some(&["disabled"]),
    )?;
    registered_unit(
        INSTANCE,
        &format!("{UNIT_DIR}/{TEMPLATE}"),
        POLICY,
        &["inactive"],
        None,
    )?;
    for unit in [HEALTH, TIMER] {
        registered_unit(
            unit,
            &format!("{UNIT_DIR}/{unit}"),
            "",
            &["active", "inactive", "activating", "deactivating", "failed"],
            None,
        )?;
    }
    let prior = if active == "active" {
        Some(service_invocation()?)
    } else {
        None
    };
    let result = (|| {
        // A stable failed unit can be explicitly recovered by its enrolled operator.
        if active == "failed" {
            systemctl(&["reset-failed", TUNNEL])?;
        }
        quiesce(action == ServiceAction::Stop)?;
        let expected = if action == ServiceAction::Stop {
            "disabled"
        } else {
            enabled.as_str()
        };
        verify_loaded(
            &unit_facts(TUNNEL)?,
            &format!("{UNIT_DIR}/{TUNNEL}"),
            "",
            "inactive",
            Some(expected),
        )?;
        verify_loaded(
            &unit_facts(SOCKET)?,
            &format!("{UNIT_DIR}/{SOCKET}"),
            "",
            "inactive",
            Some("disabled"),
        )?;
        verify_health_idle()?;
        if action == ServiceAction::Stop {
            return Ok(());
        }
        if action == ServiceAction::Start {
            systemctl(&["enable", "--now", TUNNEL])?;
        } else {
            systemctl(&["start", TUNNEL])?;
        }
        verify_loaded(
            &unit_facts(TUNNEL)?,
            &format!("{UNIT_DIR}/{TUNNEL}"),
            "",
            "active",
            Some("enabled"),
        )?;
        verify_loaded(
            &unit_facts(SOCKET)?,
            &format!("{UNIT_DIR}/{SOCKET}"),
            "",
            "active",
            Some("disabled"),
        )?;
        let current = service_invocation()?;
        if prior.as_ref() == Some(&current) {
            return Err(RotationDenied);
        }
        Ok(())
    })();
    Ok(if result.is_ok() {
        ServiceOutcome::Completed
    } else {
        ServiceOutcome::RequiresInspection
    })
}

/// Result vocabulary never claims that a remote MCP request succeeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationOutcome {
    ConfirmedRemoteUnverified,
    RejectedPriorRestored,
    UnverifiedPriorRestored,
    RecoveredProviderUnverified,
    RequiresInspection,
}

pub fn check_installed_rotation_authority() -> Result<()> {
    installed_preflight()?;
    let principal = DesktopPrincipal::from_pkexec()?;
    path_absent(PACKAGE_TRANSITION)?;
    require_no_rotation()?;
    verify_enrolled_operator(principal)?;
    Ok(())
}

fn no_manager_job(unit: &str) -> Result<()> {
    if systemctl(&["show", unit, "--property=Job", "--all", "--no-pager"])? != "Job=\n" {
        return Err(RotationDenied);
    }
    Ok(())
}

fn rotation_units() -> Result<(String, String)> {
    let facts = registered_unit(
        TUNNEL,
        &format!("{UNIT_DIR}/{TUNNEL}"),
        "",
        &["active", "inactive", "failed"],
        Some(&["enabled", "disabled"]),
    )?;
    registered_unit(
        SOCKET,
        &format!("{UNIT_DIR}/{SOCKET}"),
        "",
        &["active", "inactive"],
        Some(&["disabled"]),
    )?;
    registered_unit(
        INSTANCE,
        &format!("{UNIT_DIR}/{TEMPLATE}"),
        POLICY,
        &["inactive"],
        None,
    )?;
    for unit in [HEALTH, TIMER] {
        registered_unit(
            unit,
            &format!("{UNIT_DIR}/{unit}"),
            "",
            &["active", "inactive", "activating", "deactivating", "failed"],
            None,
        )?;
    }
    for unit in [TUNNEL, SOCKET, INSTANCE] {
        no_manager_job(unit)?;
    }
    Ok(facts)
}

fn rotation_quiesce() -> Result<()> {
    rotation_units()?;
    // Stop the periodic observer before draining the credential-bearing unit.
    // These fixed observer jobs are safe to cancel; never replace a pending tunnel job.
    command(
        "/usr/bin/systemctl",
        &["--job-mode=replace", "stop", TIMER, HEALTH],
        "45s",
    )?;
    stopped(TIMER)?;
    if unit_facts(HEALTH)?
        .lines()
        .any(|line| line == "ActiveState=failed")
    {
        systemctl(&["reset-failed", HEALTH])?;
    }
    stopped(HEALTH)?;
    if unit_facts(TUNNEL)?
        .lines()
        .any(|line| line == "ActiveState=failed")
    {
        systemctl(&["reset-failed", TUNNEL])?;
    }
    quiesce(true)?;
    verify_loaded(
        &unit_facts(TUNNEL)?,
        &format!("{UNIT_DIR}/{TUNNEL}"),
        "",
        "inactive",
        Some("disabled"),
    )?;
    verify_health_idle()
}

fn restore_prior_intent(intent: PriorIntent) -> Result<()> {
    rotation_quiesce()?;
    if intent.running() {
        systemctl(&["enable", "--now", TUNNEL])?;
        verify_loaded(
            &unit_facts(SOCKET)?,
            &format!("{UNIT_DIR}/{SOCKET}"),
            "",
            "active",
            Some("disabled"),
        )?;
    } else if intent.enabled() {
        systemctl(&["enable", TUNNEL])?;
    }
    verify_loaded(
        &unit_facts(TUNNEL)?,
        &format!("{UNIT_DIR}/{TUNNEL}"),
        "",
        if intent.running() {
            "active"
        } else {
            "inactive"
        },
        Some(if intent.enabled() {
            "enabled"
        } else {
            "disabled"
        }),
    )?;
    no_manager_job(TUNNEL)?;
    Ok(())
}

fn await_candidate(uid: u32, invocation: &str, not_before: u64) -> Result<ProviderEvidence> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    loop {
        verify_loaded(
            &unit_facts(TUNNEL)?,
            &format!("{UNIT_DIR}/{TUNNEL}"),
            "",
            "active",
            Some("disabled"),
        )?;
        if service_invocation()? != invocation {
            return Err(RotationDenied);
        }
        let evidence = rotation_evidence::observe(uid, invocation, not_before)
            .unwrap_or(ProviderEvidence::Pending);
        if evidence != ProviderEvidence::Pending {
            verify_loaded(
                &unit_facts(TUNNEL)?,
                &format!("{UNIT_DIR}/{TUNNEL}"),
                "",
                "active",
                Some("disabled"),
            )?;
            no_manager_job(TUNNEL)?;
            if service_invocation()? != invocation {
                return Err(RotationDenied);
            }
            return Ok(evidence);
        }
        if std::time::Instant::now() >= deadline {
            return Ok(ProviderEvidence::Pending);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// An interruption leaves durable intent and blocks incompatible operations.
pub fn rotate_installed(secret: zeroize::Zeroizing<Vec<u8>>) -> Result<RotationOutcome> {
    if secret.is_empty() || secret.len() > 8192 || !secret.iter().all(u8::is_ascii_graphic) {
        return Err(RotationDenied);
    }
    installed_preflight()?;
    let principal = DesktopPrincipal::from_pkexec()?;
    rotate_authorized(principal, secret)
}

fn rotate_authorized(
    principal: DesktopPrincipal,
    mut secret: zeroize::Zeroizing<Vec<u8>>,
) -> Result<RotationOutcome> {
    let _lease = manager_lease()?;
    path_absent(PACKAGE_TRANSITION)?;
    require_no_rotation()?;
    let uid = verify_enrolled_operator(principal)?;
    if inspect_managed_credential()? != ManagedCredentialState::Clean {
        return Err(RotationDenied);
    }
    let (active, enabled) = rotation_units()?;
    let intent = PriorIntent::from_unit(&active, &enabled)?;
    let prior_invocation = if intent.running() {
        Some(service_invocation()?)
    } else {
        None
    };
    let store = IntentStore::installed()?;
    // Once marker publication is attempted, any error may reflect mutation.
    let result = (|| {
        store.create(intent)?;
        rotation_quiesce()?;
        let mut transaction = ManagedCredentialRotation::begin(&mut secret)?;
        transaction.publish()?;
        let not_before = rotation_evidence::unix_ms()?;
        let candidate = (|| {
            systemctl(&["start", TUNNEL])?;
            let invocation = service_invocation()?;
            if prior_invocation.as_deref() == Some(invocation.as_str()) {
                return Err(RotationDenied);
            }
            await_candidate(uid, &invocation, not_before)
        })()
        .unwrap_or(ProviderEvidence::Pending);
        let outcome = match candidate {
            ProviderEvidence::Authenticated => {
                transaction.confirm()?;
                RotationOutcome::ConfirmedRemoteUnverified
            }
            ProviderEvidence::Rejected | ProviderEvidence::Pending => {
                // Never swap files while the provisional client can use them.
                rotation_quiesce()?;
                transaction.rollback()?;
                if candidate == ProviderEvidence::Rejected {
                    RotationOutcome::RejectedPriorRestored
                } else {
                    RotationOutcome::UnverifiedPriorRestored
                }
            }
        };
        drop(transaction);
        if inspect_managed_credential()? != ManagedCredentialState::Clean {
            return Err(RotationDenied);
        }
        restore_prior_intent(intent)?;
        store.clear(intent)?;
        Ok(outcome)
    })();
    Ok(result.unwrap_or(RotationOutcome::RequiresInspection))
}

pub fn recover_installed_rotation() -> Result<RotationOutcome> {
    installed_preflight()?;
    let principal = DesktopPrincipal::from_pkexec()?;
    recover_authorized(principal)
}

fn recover_authorized(principal: DesktopPrincipal) -> Result<RotationOutcome> {
    let _lease = manager_lease()?;
    path_absent(PACKAGE_TRANSITION)?;
    verify_enrolled_operator(principal)?;
    let store = IntentStore::installed()?;
    let intent = store.read()?.ok_or(RotationDenied)?;
    let result = (|| {
        rotation_quiesce()?;
        recover_managed_credential()?;
        restore_prior_intent(intent)?;
        store.clear(intent)
    })();
    Ok(if result.is_ok() {
        RotationOutcome::RecoveredProviderUnverified
    } else {
        RotationOutcome::RequiresInspection
    })
}

fn absent(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(RotationDenied),
    }
}

fn remove_root_file(path: &str) -> Result<()> {
    let path = Path::new(path);
    if absent(path)? {
        return Ok(());
    }
    let (parent, name) = verified_parent(path, 0)?;
    let file = File::from(
        osfs::openat(
            &parent,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let metadata = file.metadata().map_err(|_| RotationDenied)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
    {
        return Err(RotationDenied);
    }
    osfs::unlinkat(&parent, name.as_str(), AtFlags::empty()).map_err(|_| RotationDenied)?;
    parent.sync_all().map_err(|_| RotationDenied)
}

fn remove_root_empty_dir(path: &str) -> Result<()> {
    let path = Path::new(path);
    if absent(path)? {
        return Ok(());
    }
    let (parent, name) = verified_parent(path, 0)?;
    let directory = File::from(
        osfs::openat(
            &parent,
            name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let info = directory.metadata().map_err(|_| RotationDenied)?;
    if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
        return Err(RotationDenied);
    }
    osfs::unlinkat(&parent, name.as_str(), AtFlags::REMOVEDIR).map_err(|_| RotationDenied)?;
    parent.sync_all().map_err(|_| RotationDenied)
}

fn stopped(unit: &str) -> Result<()> {
    let facts = systemctl(&[
        "show",
        unit,
        "--property=ActiveState",
        "--property=Job",
        "--all",
        "--no-pager",
    ])?;
    let lines: Vec<_> = facts.lines().collect();
    if lines.len() != 2 || !lines.contains(&"ActiveState=inactive") || !lines.contains(&"Job=") {
        return Err(RotationDenied);
    }
    Ok(())
}

fn quiesce(disable: bool) -> Result<()> {
    systemctl(&["daemon-reload"])?;
    if disable {
        systemctl(&["disable", "--now", TUNNEL])?;
        systemctl(&["disable", "--now", SOCKET])?;
    } else {
        systemctl(&["stop", TUNNEL, SOCKET])?;
    }
    systemctl(&["stop", TIMER, HEALTH])?;
    // A failed observer is safe to reset after stopping it.
    let health = unit_facts(HEALTH)?;
    if health.lines().any(|line| line == "ActiveState=failed") {
        systemctl(&["reset-failed", HEALTH])?;
    }
    stopped(TIMER)?;
    stopped(HEALTH)?;
    // Accepted connections are independent service instances. Stop the fixed
    // template family, then require no active/pending units before cleanup.
    let instances = systemctl(&[
        "list-units",
        "--all",
        "--type=service",
        "--state=active,activating,deactivating,reloading",
        "--plain",
        "--no-legend",
        "rdc-mcp-relay@*.service",
    ])?;
    for line in instances.lines() {
        let name = line.split_whitespace().next().ok_or(RotationDenied)?;
        if !name.starts_with("rdc-mcp-relay@") || !name.ends_with(".service") || name.len() > 256 {
            return Err(RotationDenied);
        }
        systemctl(&["stop", name])?;
    }
    stopped(TUNNEL)?;
    stopped(SOCKET)?;
    let active = systemctl(&[
        "list-units",
        "--all",
        "--type=service",
        "--state=active,activating,deactivating,reloading",
        "--plain",
        "--no-legend",
        "rdc-mcp-relay@*.service",
    ])?;
    if !active.trim().is_empty() {
        return Err(RotationDenied);
    }
    Ok(())
}

fn lookup_optional(database: &str, name: &str) -> Result<Option<String>> {
    let output = Command::new("/usr/bin/timeout")
        .args([
            "--signal=TERM",
            "--kill-after=1s",
            "5s",
            "/usr/bin/getent",
            database,
            name,
        ])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| RotationDenied)?;
    if output.status.code() == Some(2) && output.stdout.is_empty() {
        return Ok(None);
    }
    if !output.status.success() || output.stdout.len() > 4096 {
        return Err(RotationDenied);
    }
    Ok(Some(
        String::from_utf8(output.stdout).map_err(|_| RotationDenied)?,
    ))
}

fn remove_provider_group(expected: Option<u32>) -> Result<()> {
    let Some(group) = lookup_optional("group", "rdc-tunnel-provider")? else {
        return Ok(());
    };
    let fields: Vec<_> = group
        .strip_suffix('\n')
        .ok_or(RotationDenied)?
        .split(':')
        .collect();
    if fields.len() != 4 || fields[0] != "rdc-tunnel-provider" || !fields[3].is_empty() {
        return Err(RotationDenied);
    }
    let gid: u32 = fields[2].parse().map_err(|_| RotationDenied)?;
    if gid == 0 || expected.is_some_and(|value| value != gid) {
        return Err(RotationDenied);
    }
    command("/usr/sbin/groupdel", &["rdc-tunnel-provider"], "15s")?;
    Ok(())
}

fn remove_provider_state() -> Result<()> {
    const STATE: &str = "/var/lib/rdc-split-tunnel";
    const STATUS: &str = "/run/rdc-split-health";
    let Some(passwd) = lookup_optional("passwd", "rdc-tunnel-provider")? else {
        if !absent(Path::new(STATE))? || !absent(Path::new(STATUS))? {
            return Err(RotationDenied);
        }
        return remove_provider_group(None);
    };
    let line = passwd.strip_suffix('\n').ok_or(RotationDenied)?;
    let fields: Vec<_> = line.split(':').collect();
    if fields.len() != 7
        || line.contains('\n')
        || fields[0] != "rdc-tunnel-provider"
        || fields[5] != STATE
        || fields[6] != "/usr/sbin/nologin"
    {
        return Err(RotationDenied);
    }
    let uid: u32 = fields[2].parse().map_err(|_| RotationDenied)?;
    let gid: u32 = fields[3].parse().map_err(|_| RotationDenied)?;
    if uid == 0 || gid == 0 {
        return Err(RotationDenied);
    }
    for dir in [STATE, STATUS] {
        let state = Path::new(dir);
        if !absent(state)? {
            let _ = verified_parent(state, 0)?;
            let info = std::fs::symlink_metadata(state).map_err(|_| RotationDenied)?;
            if !info.is_dir()
                || info.file_type().is_symlink()
                || info.uid() != uid
                || state.canonicalize().map_err(|_| RotationDenied)? != state
            {
                return Err(RotationDenied);
            }
            // This fixed dedicated service state tree belongs only to the
            // quiesced provider account. Rust Linux remove_dir_all does not
            // follow symlinks. Never remove the desktop user's home or files.
            std::fs::remove_dir_all(state).map_err(|_| RotationDenied)?;
        }
    }
    command("/usr/sbin/userdel", &["rdc-tunnel-provider"], "15s")?;
    remove_provider_group(Some(gid))
}

fn remove_enrollment() -> Result<()> {
    stage(quiesce(true), "remove_quiesce")?;
    if !absent(Path::new("/etc/rdc/tunnel/private"))? {
        stage(
            retire_owned_credential(
                Path::new("/etc/rdc/tunnel/private/control-plane-api-key"),
                0,
            ),
            "remove_credential_transaction",
        )?;
    }
    stage(
        remove_root_file("/etc/rdc/tunnel/profiles/rdc-managed.yaml"),
        "remove_profile",
    )?;
    stage(remove_root_file(POLICY), "remove_relay_policy")?;
    for directory in [
        "/etc/rdc/tunnel/private",
        "/etc/rdc/tunnel/profiles",
        "/etc/rdc/tunnel",
        POLICY_DIR,
        "/run/rdc-mcp-relay",
    ] {
        stage(remove_root_empty_dir(directory), "remove_owned_directory")?;
    }
    // /etc/rdc can contain unrelated root-managed content; remove it only
    // when empty, without treating other products' files as our residue.
    if let Ok(mut entries) = std::fs::read_dir("/etc/rdc") {
        if entries.next().is_none() {
            remove_root_empty_dir("/etc/rdc")?;
        }
    }
    stage(remove_provider_state(), "remove_provider_identity")?;
    stage(systemctl(&["daemon-reload"]), "remove_reload")?;
    Ok(())
}

fn transition_marker(value: &str) -> Result<()> {
    let (parent, name) = verified_parent(Path::new(PACKAGE_TRANSITION), 0)?;
    let mut file = File::from(
        osfs::openat(
            &parent,
            name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| RotationDenied)?,
    );
    file.write_all(value.as_bytes())
        .map_err(|_| RotationDenied)?;
    file.sync_all().map_err(|_| RotationDenied)?;
    parent.sync_all().map_err(|_| RotationDenied)
}

fn current_transition() -> Result<Option<String>> {
    let path = Path::new(PACKAGE_TRANSITION);
    if absent(path)? {
        return Ok(None);
    }
    root_file(path, false)?;
    let info = std::fs::metadata(path).map_err(|_| RotationDenied)?;
    if info.mode() & 0o777 != 0o600 || info.len() > 32 {
        return Err(RotationDenied);
    }
    let value = std::fs::read_to_string(path).map_err(|_| RotationDenied)?;
    if !["remove", "upgrade-active", "upgrade-inactive"].contains(&value.as_str()) {
        return Err(RotationDenied);
    }
    Ok(Some(value))
}

/// Explicit administrator-authorized disconnect, or root package removal.
/// The package manager already has administrator authority. No user-selected
/// process, path, service, or cleanup target is accepted.
pub fn remove_installed(from_package_manager: bool) -> Result<()> {
    installed_preflight()?;
    let principal = if from_package_manager {
        None
    } else {
        Some(DesktopPrincipal::from_pkexec()?)
    };
    let _lease = manager_lease()?;
    require_no_rotation()?;
    if let Some(principal) = principal {
        path_absent(PACKAGE_TRANSITION)?;
        if !absent(Path::new(POLICY))? {
            root_file(Path::new(POLICY), false)?;
            let policy = std::fs::read_to_string(POLICY).map_err(|_| RotationDenied)?;
            if policy != principal.socket_policy() {
                return Err(RotationDenied);
            }
        }
    } else if current_transition()?.as_deref() != Some("remove") {
        remove_root_file(PACKAGE_TRANSITION)?;
        transition_marker("remove")?;
    }
    remove_enrollment()
}

/// Upgrade preserves the previously authorized configuration. It never
/// infers desired running state from enablement alone or starts a stopped
/// service merely because its boot registration remains enabled.
pub fn package_quiesce() -> Result<()> {
    installed_preflight()?;
    let _lease = manager_lease()?;
    path_absent(PACKAGE_TRANSITION)?;
    require_no_rotation()?;
    systemctl(&["daemon-reload"])?;
    let facts = unit_facts(TUNNEL)?;
    let running = facts.lines().any(|line| line == "ActiveState=active");
    let enabled = facts.lines().any(|line| line == "UnitFileState=enabled");
    verify_loaded(
        &facts,
        &format!("{UNIT_DIR}/{TUNNEL}"),
        "",
        if running { "active" } else { "inactive" },
        Some(if enabled { "enabled" } else { "disabled" }),
    )?;
    transition_marker(if running && enabled {
        "upgrade-active"
    } else {
        "upgrade-inactive"
    })?;
    quiesce(false)
}

pub fn package_resume() -> Result<()> {
    installed_preflight()?;
    let _lease = stage(manager_lease(), "package_resume_lease")?;
    stage(require_no_rotation(), "package_resume_rotation_pending")?;
    stage(systemctl(&["daemon-reload"]), "package_resume_reload")?;
    let facts = stage(unit_facts(TUNNEL), "package_resume_tunnel_facts")?;
    let transition = stage(current_transition(), "package_resume_transition")?;
    if transition.as_deref() == Some("remove") {
        return Err(RotationDenied);
    }
    let enabled = facts.lines().any(|line| line == "UnitFileState=enabled");
    stage(
        verify_loaded(
            &facts,
            &format!("{UNIT_DIR}/{TUNNEL}"),
            "",
            "inactive",
            Some(if enabled { "enabled" } else { "disabled" }),
        ),
        "package_resume_tunnel_registration",
    )?;
    stage(verify_health_idle(), "package_resume_health_registration")?;
    if transition.as_deref() == Some("upgrade-active") {
        if !enabled {
            return Err(RotationDenied);
        }
        root_file(Path::new(POLICY), false)?;
        root_file(
            Path::new("/etc/rdc/tunnel/profiles/rdc-managed.yaml"),
            false,
        )?;
        root_file(
            Path::new("/etc/rdc/tunnel/private/control-plane-api-key"),
            false,
        )?;
        verify_loaded(
            &unit_facts(SOCKET)?,
            &format!("{UNIT_DIR}/{SOCKET}"),
            "",
            "inactive",
            Some("disabled"),
        )?;
        verify_loaded(
            &unit_facts(INSTANCE)?,
            &format!("{UNIT_DIR}/{TEMPLATE}"),
            POLICY,
            "inactive",
            None,
        )?;
        // Consume the resume intent before dispatch, so a lost completion
        // acknowledgement cannot cause a second automatic activation.
        remove_root_file(PACKAGE_TRANSITION)?;
        systemctl(&["start", TUNNEL])?;
        verify_loaded(
            &unit_facts(TUNNEL)?,
            &format!("{UNIT_DIR}/{TUNNEL}"),
            "",
            "active",
            Some("enabled"),
        )?;
    } else if transition.is_some() {
        remove_root_file(PACKAGE_TRANSITION)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires disposable hosted package plus synthetic provider"]
    fn hosted_rotation_service_fixture() {
        for (name, expected) in [
            ("GITHUB_ACTIONS", "true"),
            ("RUNNER_ENVIRONMENT", "github-hosted"),
            ("RUNNER_OS", "Linux"),
            ("GITHUB_REPOSITORY", "roymejia2217/RDesktopCommander"),
        ] {
            assert_eq!(std::env::var(name).as_deref(), Ok(expected));
        }
        assert_eq!(rustix::process::getuid().as_raw(), 0);
        assert_eq!(rustix::process::geteuid().as_raw(), 0);
        installed_package_custody().unwrap();
        let profile = std::fs::read_to_string("/etc/rdc/tunnel/profiles/rdc-managed.yaml").unwrap();
        let base = profile
            .lines()
            .find_map(|line| line.strip_prefix("  base_url: \"http://127.0.0.1:"))
            .and_then(|port| port.strip_suffix('"'));
        assert!(base
            .and_then(|port| port.parse::<u16>().ok())
            .is_some_and(|port| port != 0));
        assert!(profile
            .lines()
            .any(|line| line == "  tunnel_id: \"tunnel_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\""));
        let account = command(
            "/usr/bin/getent",
            &["passwd", "rdc-split-e2e-desktop"],
            "5s",
        )
        .unwrap();
        let fields: Vec<_> = account.trim_end().split(':').collect();
        assert!(
            fields.len() == 7
                && fields[0] == "rdc-split-e2e-desktop"
                && fields[5] == "/var/lib/rdc-split-e2e-desktop"
        );
        let principal = DesktopPrincipal::hosted_fixture(
            fields[2].parse().unwrap(),
            fields[3].parse().unwrap(),
        )
        .unwrap();
        verify_enrolled_operator(principal).unwrap();
        const OLD: &[u8] = b"rdc-synthetic-split-key-not-real";
        const ROTATED: &[u8] = b"rdc-synthetic-split-key-rotated";
        const REJECTED: &[u8] = b"rdc-synthetic-split-key-rejected";
        const KEY: &str = "/etc/rdc/tunnel/private/control-plane-api-key";
        let scenario = std::env::var("RDC_ROTATION_SCENARIO").unwrap();
        let (prior, candidate, expected, running) = match scenario.as_str() {
            "accepted" => (
                OLD,
                ROTATED,
                RotationOutcome::ConfirmedRemoteUnverified,
                true,
            ),
            "rejected" => (
                ROTATED,
                REJECTED,
                RotationOutcome::RejectedPriorRestored,
                true,
            ),
            "stopped" => (
                ROTATED,
                OLD,
                RotationOutcome::ConfirmedRemoteUnverified,
                false,
            ),
            "recovered" => (
                OLD,
                ROTATED,
                RotationOutcome::RecoveredProviderUnverified,
                true,
            ),
            _ => panic!("unknown fixture scenario"),
        };
        let initial = zeroize::Zeroizing::new(std::fs::read(KEY).unwrap());
        assert!(
            initial.as_slice() == prior,
            "not the expected synthetic prior key"
        );
        drop(initial);
        let prior_intent = if running {
            PriorIntent::RunningEnabled
        } else {
            PriorIntent::StoppedDisabled
        };
        let (active, enabled) = rotation_units().unwrap();
        assert_eq!(PriorIntent::from_unit(&active, &enabled), Ok(prior_intent));
        let result = if scenario == "recovered" {
            {
                let _lease = manager_lease().unwrap();
                IntentStore::installed()
                    .unwrap()
                    .create(prior_intent)
                    .unwrap();
                rotation_quiesce().unwrap();
                let mut candidate = zeroize::Zeroizing::new(candidate.to_vec());
                let mut transaction = ManagedCredentialRotation::begin(&mut candidate).unwrap();
                transaction.publish().unwrap();
                // Simulate process-state loss after publication, before provider confirmation.
                drop(transaction);
            }
            assert!(require_no_rotation().is_err());
            recover_authorized(principal).unwrap()
        } else {
            rotate_authorized(principal, zeroize::Zeroizing::new(candidate.to_vec())).unwrap()
        };
        assert_eq!(result, expected);
        let final_key = zeroize::Zeroizing::new(std::fs::read(KEY).unwrap());
        let expected_key = if expected == RotationOutcome::ConfirmedRemoteUnverified {
            candidate
        } else {
            prior
        };
        assert!(
            final_key.as_slice() == expected_key,
            "synthetic transaction key mismatch"
        );
        let (active, enabled) = rotation_units().unwrap();
        assert_eq!(PriorIntent::from_unit(&active, &enabled), Ok(prior_intent));
        assert!(require_no_rotation().is_ok());
        assert_eq!(
            inspect_managed_credential(),
            Ok(ManagedCredentialState::Clean)
        );
    }

    #[test]
    fn service_actions_require_known_stable_registration() {
        assert!(service_action_allowed(
            ServiceAction::Start,
            "inactive",
            "disabled"
        ));
        assert!(service_action_allowed(
            ServiceAction::Start,
            "inactive",
            "enabled"
        ));
        assert!(service_action_allowed(
            ServiceAction::Stop,
            "active",
            "enabled"
        ));
        assert!(service_action_allowed(
            ServiceAction::Stop,
            "inactive",
            "disabled"
        ));
        assert!(service_action_allowed(
            ServiceAction::Restart,
            "active",
            "enabled"
        ));
        assert!(!service_action_allowed(
            ServiceAction::Restart,
            "inactive",
            "enabled"
        ));
        assert!(!service_action_allowed(
            ServiceAction::Start,
            "active",
            "enabled"
        ));
        assert!(service_action_allowed(
            ServiceAction::Start,
            "failed",
            "enabled"
        ));
        assert!(service_action_allowed(
            ServiceAction::Stop,
            "failed",
            "enabled"
        ));
        assert!(!service_action_allowed(
            ServiceAction::Restart,
            "failed",
            "enabled"
        ));
        for action in [
            ServiceAction::Start,
            ServiceAction::Stop,
            ServiceAction::Restart,
        ] {
            assert!(!service_action_allowed(action, "activating", "enabled"));
            assert!(!service_action_allowed(action, "active", "disabled"));
            assert!(!service_action_allowed(action, "inactive", "masked"));
        }
    }

    #[test]
    fn invocation_requires_exact_nonzero_id() {
        assert!(parse_service_invocation("0123456789abcdef0123456789abcdef\n").is_ok());
        for invalid in [
            "",
            "00000000000000000000000000000000\n",
            "ABCDEF\n",
            "0123456789abcdef0123456789abcdef\nextra\n",
        ] {
            assert!(parse_service_invocation(invalid).is_err());
        }
    }
    #[test]
    fn systemd_facts_require_exact_fragment_dropins_and_state() {
        let facts = "LoadState=loaded\nActiveState=inactive\nFragmentPath=/usr/lib/systemd/system/rdc-split-tunnel.service\nDropInPaths=\nUnitFileState=disabled\n";
        assert!(verify_loaded(
            facts,
            "/usr/lib/systemd/system/rdc-split-tunnel.service",
            "",
            "inactive",
            Some("disabled")
        )
        .is_ok());
        assert!(verify_loaded(
            &facts.replace("DropInPaths=", "DropInPaths=/tmp/other"),
            "/usr/lib/systemd/system/rdc-split-tunnel.service",
            "",
            "inactive",
            Some("disabled")
        )
        .is_err());
        assert!(verify_loaded(
            &facts.replace("inactive", "active"),
            "/usr/lib/systemd/system/rdc-split-tunnel.service",
            "",
            "inactive",
            Some("disabled")
        )
        .is_err());
        assert!(verify_loaded(
            &format!("{facts}LoadState=loaded\n"),
            "/usr/lib/systemd/system/rdc-split-tunnel.service",
            "",
            "inactive",
            Some("disabled")
        )
        .is_err());
    }
}
