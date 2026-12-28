//! Fixed installed split-principal enrollment transaction. Root authorization
//! is supplied by the local OS policy, not by any MCP route or user argument.
//! Packaged in unpublished candidates; release requires lifecycle acceptance.
use crate::linux::{retire_owned_credential, verified_parent};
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
    command("/usr/bin/systemctl", args, "45s")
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

fn provider_identity(desktop: DesktopPrincipal) -> Result<()> {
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
    Ok(())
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
