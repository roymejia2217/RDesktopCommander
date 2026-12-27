//! Fixed installed split-principal enrollment transaction. Root authorization
//! is supplied by the local OS policy, not by any MCP route or user argument.
//! This candidate is not packaged until its lifecycle acceptance is complete.
use crate::linux::verified_parent;
use crate::{
    prepare_root_enrollment, DesktopPrincipal, EnrollmentInput, RootPreparation, RotationDenied,
};
use rustix::fs::{self as osfs, Mode, OFlags};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

type Result<T> = std::result::Result<T, RotationDenied>;
const ROOT: &str = "/opt/r-desktop-commander";
const HELPER: &str = "/opt/r-desktop-commander/rdc-linux-enrollment";
const TUNNEL: &str = "rdc-split-tunnel.service";
const SOCKET: &str = "rdc-mcp-relay.socket";
const TEMPLATE: &str = "rdc-mcp-relay@.service";
const INSTANCE: &str = "rdc-mcp-relay@rdc-preflight.service";
const UNIT_DIR: &str = "/usr/lib/systemd/system";
const POLICY_DIR: &str = "/etc/systemd/system/rdc-mcp-relay@.service.d";
const POLICY: &str = "/etc/systemd/system/rdc-mcp-relay@.service.d/10-rdc-desktop.conf";
const SYSUSERS: &str = "/usr/lib/sysusers.d/rdc-tunnel-provider.conf";
const LEASE: &str = "/run/rdc-enrollment-operation.lock";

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

fn installed_preflight() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0
        || rustix::process::getuid().as_raw() != 0
        || std::env::current_exe().map_err(|_| RotationDenied)? != Path::new(HELPER)
    {
        return Err(RotationDenied);
    }
    for executable in [
        HELPER,
        &format!("{ROOT}/runtime/node"),
        &format!("{ROOT}/tools/tunnel-client/tunnel-client"),
    ] {
        root_file(Path::new(executable), true)?;
    }
    for file in [
        format!("{ROOT}/dist/index.js"),
        format!("{ROOT}/dist/platform/linux/tunnel-mcp-relay.js"),
        format!("{UNIT_DIR}/{TUNNEL}"),
        format!("{UNIT_DIR}/{SOCKET}"),
        format!("{UNIT_DIR}/{TEMPLATE}"),
        SYSUSERS.to_owned(),
    ] {
        root_file(Path::new(&file), false)?;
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

fn verify_idle_units() -> Result<()> {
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
