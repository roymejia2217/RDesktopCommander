//! Local enrollment principal selection. A caller-supplied UID, same-UID MCP
//! session, or tunnel health observation does not authorize root operations.
use crate::RotationDenied;
use std::process::Command;

type Result<T> = std::result::Result<T, RotationDenied>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesktopPrincipal {
    uid: u32,
    gid: u32,
}

fn strict_id(value: &str) -> Result<u32> {
    if value.is_empty()
        || value.len() > 10
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(RotationDenied);
    }
    let id: u32 = value.parse().map_err(|_| RotationDenied)?;
    if id == 0 || id == u32::MAX {
        return Err(RotationDenied);
    }
    Ok(id)
}

fn parse_desktop_account(expected: u32, passwd: &str, login: &str) -> Result<DesktopPrincipal> {
    let line = passwd.strip_suffix('\n').ok_or(RotationDenied)?;
    if line.contains('\n') || line.contains('\r') || line.len() > 4096 {
        return Err(RotationDenied);
    }
    let fields: Vec<_> = line.split(':').collect();
    if fields.len() != 7
        || strict_id(fields[2])? != expected
        || fields[0].is_empty()
        || !fields[5].starts_with('/')
        || fields[5] == "/"
        || fields[6].ends_with("/nologin")
        || fields[6].ends_with("/false")
    {
        return Err(RotationDenied);
    }
    let gid = strict_id(fields[3])?;
    // The active user has a local runtime directory. Polkit separately
    // requires a local active subject and a non-cached administrator prompt.
    let expected_uid = format!("UID={expected}");
    let expected_path = format!("RuntimePath=/run/user/{expected}");
    let facts: Vec<_> = login.lines().collect();
    if facts.len() != 3
        || !facts.contains(&expected_uid.as_str())
        || !facts.contains(&expected_path.as_str())
        || !facts.contains(&"State=active")
    {
        return Err(RotationDenied);
    }
    Ok(DesktopPrincipal { uid: expected, gid })
}

fn bounded_observation(executable: &str, arguments: &[&str]) -> Result<String> {
    let output = Command::new("/usr/bin/timeout")
        .args(["--signal=TERM", "--kill-after=1s", "5s", executable])
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map_err(|_| RotationDenied)?;
    if !output.status.success() || output.stdout.len() > 4096 {
        return Err(RotationDenied);
    }
    String::from_utf8(output.stdout).map_err(|_| RotationDenied)
}

impl DesktopPrincipal {
    /// Invoked only by the future installed root helper through the exact
    /// pkexec policy. Direct root execution is equivalent to administrator
    /// authority, not remote same-UID authorization.
    pub fn from_pkexec() -> Result<Self> {
        if rustix::process::geteuid().as_raw() != 0 || rustix::process::getuid().as_raw() != 0 {
            return Err(RotationDenied);
        }
        let raw = std::env::var("PKEXEC_UID").map_err(|_| RotationDenied)?;
        let uid = strict_id(&raw)?;
        let passwd = bounded_observation("/usr/bin/getent", &["passwd", &raw])?;
        let login = bounded_observation(
            "/usr/bin/loginctl",
            &[
                "show-user",
                &raw,
                "--property=UID",
                "--property=RuntimePath",
                "--property=State",
                "--no-pager",
            ],
        )?;
        parse_desktop_account(uid, &passwd, &login)
    }

    #[cfg(test)]
    pub(crate) fn hosted_fixture(uid: u32, gid: u32) -> Result<Self> {
        if uid == 0 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
            return Err(RotationDenied);
        }
        Ok(Self { uid, gid })
    }

    pub fn uid(self) -> u32 {
        self.uid
    }

    /// This is the sole desktop instance policy; no shell, path, user-supplied
    /// unit text, arbitrary executable or secret is accepted.
    pub fn socket_policy(self) -> String {
        format!("[Service]\nUser={}\nGroup={}\nExecCondition=\nEnvironment=XDG_RUNTIME_DIR=/run/user/{}\nEnvironment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{}/bus\n", self.uid, self.gid, self.uid, self.uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASSWD: &str = "fixture:x:1000:1000:Fixture:/home/fixture:/bin/bash\n";
    const LOGIN: &str = "UID=1000\nRuntimePath=/run/user/1000\nState=active\n";

    #[test]
    fn exact_active_nonroot_desktop_generates_fixed_unit_policy() {
        let result = parse_desktop_account(1000, PASSWD, LOGIN).unwrap();
        assert_eq!(result.uid(), 1000);
        assert_eq!(result.socket_policy(), "[Service]\nUser=1000\nGroup=1000\nExecCondition=\nEnvironment=XDG_RUNTIME_DIR=/run/user/1000\nEnvironment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\n");
    }
    #[test]
    fn mismatched_inactive_root_and_ambiguous_identities_are_denied() {
        for value in ["0", "01", "1\n", "-1", "4294967295", ""] {
            assert!(strict_id(value).is_err());
        }
        assert!(parse_desktop_account(1001, PASSWD, LOGIN).is_err());
        assert!(parse_desktop_account(1000, PASSWD, &LOGIN.replace("active", "closing")).is_err());
        assert!(parse_desktop_account(1000, PASSWD, &format!("{LOGIN}State=active\n")).is_err());
        assert!(
            parse_desktop_account(1000, &PASSWD.replace(":1000:Fixture", ":0:Fixture"), LOGIN)
                .is_err()
        );
        assert!(parse_desktop_account(
            1000,
            &PASSWD.replace("/bin/bash", "/usr/sbin/nologin"),
            LOGIN
        )
        .is_err());
    }
}
