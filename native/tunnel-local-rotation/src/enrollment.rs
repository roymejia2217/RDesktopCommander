//! Root-owned first-run custody for the split-principal Linux candidate.
//! No installer or remotely callable MCP method invokes this module yet.
use crate::linux::{
    publish_root_initial_file, verified_parent, InitialPublication, RotationDenied,
};
use rustix::fs::{self as osfs, Mode, OFlags};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use zeroize::Zeroizing;

const ROOT: &str = "/etc/rdc/tunnel";
const MAX_ID: usize = 128;
const MAX_KEY: usize = 8192;
const MAX_INPUT: usize = MAX_ID + 1 + MAX_KEY;
type Result<T> = std::result::Result<T, RotationDenied>;

/// Deliberately does not implement Debug, Display, Clone or serialization.
pub struct EnrollmentInput {
    tunnel_id: String,
    secret: Zeroizing<Vec<u8>>,
}

impl EnrollmentInput {
    /// One bounded stdin request: ASCII tunnel ID, LF, then key bytes.
    /// There is no trailing LF and the key never belongs in argv or env.
    pub fn read_from(input: impl Read) -> Result<Self> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT + 1));
        input
            .take((MAX_INPUT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| RotationDenied)?;
        if bytes.len() > MAX_INPUT {
            return Err(RotationDenied);
        }
        let split = bytes
            .iter()
            .position(|b| *b == b'\n')
            .ok_or(RotationDenied)?;
        let (id, rest) = bytes.split_at(split);
        let key = &rest[1..];
        if id.len() > MAX_ID
            || !id.starts_with(b"tunnel_")
            || id.len() == 7
            || !id[7..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            || key.is_empty()
            || key.len() > MAX_KEY
            || !key.iter().all(u8::is_ascii_graphic)
        {
            return Err(RotationDenied);
        }
        Ok(Self {
            tunnel_id: std::str::from_utf8(id)
                .map_err(|_| RotationDenied)?
                .to_owned(),
            secret: Zeroizing::new(key.to_vec()),
        })
    }

    /// All values except the validated tunnel ID are fixed. No key is embedded.
    pub fn profile(&self) -> String {
        format!(
            "config_version: 1\ncontrol_plane:\n  base_url: https://api.openai.com\n  tunnel_id: {}\n  api_key: file:/run/credentials/rdc-split-tunnel.service/control-plane-api-key\nadmin_ui:\n  open_browser: false\n",
            self.tunnel_id
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootPreparation {
    DurableProviderUnverified,
    RequiresInspection,
}

fn root_identity() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0 || rustix::process::getuid().as_raw() != 0 {
        return Err(RotationDenied);
    }
    Ok(())
}

fn open_directory(parent: &File, name: &str, mode: u32) -> Result<File> {
    let directory = File::from(
        osfs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let metadata = directory.metadata().map_err(|_| RotationDenied)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o777 != mode {
        return Err(RotationDenied);
    }
    Ok(directory)
}

fn new_directory(parent: &File, name: &str, mode: u32) -> Result<File> {
    osfs::mkdirat(parent, name, Mode::from_bits_truncate(mode)).map_err(|_| RotationDenied)?;
    let directory = File::from(
        osfs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    osfs::fchmod(&directory, Mode::from_bits_truncate(mode)).map_err(|_| RotationDenied)?;
    let metadata = directory.metadata().map_err(|_| RotationDenied)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o777 != mode {
        return Err(RotationDenied);
    }
    parent.sync_all().map_err(|_| RotationDenied)?;
    Ok(directory)
}

fn write_profile(directory: &File, profile: &str) -> Result<()> {
    let mut file = File::from(
        osfs::openat(
            directory,
            "rdc-managed.yaml",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| RotationDenied)?,
    );
    file.write_all(profile.as_bytes())
        .map_err(|_| RotationDenied)?;
    osfs::fchmod(&file, Mode::from_bits_truncate(0o644)).map_err(|_| RotationDenied)?;
    file.sync_all().map_err(|_| RotationDenied)?;
    directory.sync_all().map_err(|_| RotationDenied)
}

fn prepare_at(root: &Path, input: &mut EnrollmentInput) -> Result<RootPreparation> {
    root_identity()?;
    let (parent, name) = verified_parent(root, 0)?;
    // Once exclusive mkdir succeeds, failure is explicitly uncertain and
    // preserves partial state for a separately authorized recovery.
    if osfs::mkdirat(&parent, name.as_str(), Mode::RUSR | Mode::WUSR | Mode::XUSR).is_err() {
        return Err(RotationDenied);
    }
    let result = (|| {
        let directory = open_directory(&parent, &name, 0o700)?;
        let private = new_directory(&directory, "private", 0o700)?;
        let profiles = new_directory(&directory, "profiles", 0o755)?;
        write_profile(&profiles, &input.profile())?;
        let key = root.join("private/control-plane-api-key");
        if publish_root_initial_file(&key, &mut input.secret)?
            != InitialPublication::DurableProviderUnverified
        {
            return Err(RotationDenied);
        }
        private.sync_all().map_err(|_| RotationDenied)?;
        // Only the profile becomes readable. The key directory stays 0700.
        osfs::fchmod(&directory, Mode::from_bits_truncate(0o755)).map_err(|_| RotationDenied)?;
        directory.sync_all().map_err(|_| RotationDenied)?;
        parent.sync_all().map_err(|_| RotationDenied)?;
        Ok(())
    })();
    Ok(if result.is_ok() {
        RootPreparation::DurableProviderUnverified
    } else {
        RootPreparation::RequiresInspection
    })
}

/// Real root-only fixed-path preparation. Never replaces an existing enrollment.
/// This only establishes local filesystem custody; it does not authorize a
/// desktop user, register system services or authenticate to OpenAI.
pub fn prepare_root_enrollment(mut input: EnrollmentInput) -> Result<RootPreparation> {
    root_identity()?;
    let (etc, name) = verified_parent(Path::new("/etc/rdc"), 0)?;
    match open_directory(&etc, &name, 0o755) {
        Ok(_) => {}
        Err(_) => {
            new_directory(&etc, &name, 0o755)?;
        }
    }
    prepare_at(Path::new(ROOT), &mut input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_and_profile_are_bounded_and_secret_free() {
        let value = EnrollmentInput::read_from(&b"tunnel_fixture-id\nsynthetic-key"[..]).unwrap();
        assert!(value.profile().contains("tunnel_id: tunnel_fixture-id"));
        assert!(value
            .profile()
            .contains("file:/run/credentials/rdc-split-tunnel.service/control-plane-api-key"));
        assert!(!value.profile().contains("synthetic-key"));
        for invalid in [
            b"tunnel_\nkey".as_slice(),
            b"tunnel_x;z\nkey",
            b"tunnel_x\n",
            b"tunnel_x\nkey\n",
            b"tunnel_x\nkey with space",
        ] {
            assert!(EnrollmentInput::read_from(invalid).is_err());
        }
        assert!(EnrollmentInput::read_from(vec![b'x'; MAX_INPUT + 1].as_slice()).is_err());
    }

    #[test]
    fn ordinary_user_cannot_prepare_root_custody() {
        if rustix::process::geteuid().as_raw() != 0 {
            let value = EnrollmentInput::read_from(&b"tunnel_fixture\nsynthetic-key"[..]).unwrap();
            assert!(prepare_root_enrollment(value).is_err());
        }
    }

    #[test]
    #[ignore = "requires explicit disposable hosted root fixture"]
    fn root_fixture_publishes_only_private_key_and_refuses_overwrite() {
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        assert_eq!(rustix::process::geteuid().as_raw(), 0);
        let fixture = tempfile::tempdir().unwrap();
        let target = fixture.path().join("tunnel");
        let mut value = EnrollmentInput::read_from(&b"tunnel_fixture\nsynthetic-key"[..]).unwrap();
        assert_eq!(
            prepare_at(&target, &mut value).unwrap(),
            RootPreparation::DurableProviderUnverified
        );
        let key = target.join("private/control-plane-api-key");
        assert_eq!(std::fs::metadata(&key).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(target.join("private")).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(target.join("profiles/rdc-managed.yaml"))
                .unwrap()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(std::fs::read(&key).unwrap(), b"synthetic-key");
        let mut second =
            EnrollmentInput::read_from(&b"tunnel_other\nother-synthetic-key"[..]).unwrap();
        assert!(prepare_at(&target, &mut second).is_err());
        assert_eq!(std::fs::read(&key).unwrap(), b"synthetic-key");
    }
}
