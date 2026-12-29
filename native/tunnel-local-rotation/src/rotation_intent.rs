//! Durable, secret-free desired-state record for protected credential rotation.
//! The installed caller must hold the exclusive manager lease throughout.
use crate::linux::{durable_unnamed_file, link_unnamed_file, read_private_file, verified_parent};
use crate::RotationDenied;
use rustix::fs::{self as osfs, AtFlags};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

type Result<T> = std::result::Result<T, RotationDenied>;
pub(crate) const INTENT_PATH: &str = "/etc/rdc/tunnel/private/.rdc-rotation-intent";
const MARKER: &str = ".rdc-rotation-intent";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PriorIntent {
    RunningEnabled,
    StoppedEnabled,
    StoppedDisabled,
}

impl PriorIntent {
    pub(crate) fn from_unit(active: &str, enabled: &str) -> Result<Self> {
        match (active, enabled) {
            ("active", "enabled") => Ok(Self::RunningEnabled),
            ("inactive" | "failed", "enabled") => Ok(Self::StoppedEnabled),
            ("inactive" | "failed", "disabled") => Ok(Self::StoppedDisabled),
            _ => Err(RotationDenied),
        }
    }

    pub(crate) fn running(self) -> bool {
        self == Self::RunningEnabled
    }

    pub(crate) fn enabled(self) -> bool {
        self != Self::StoppedDisabled
    }

    fn encode(self) -> &'static [u8] {
        match self {
            Self::RunningEnabled => b"RDC-ROT-INTENT-v1\nrunning-enabled\n",
            Self::StoppedEnabled => b"RDC-ROT-INTENT-v1\nstopped-enabled\n",
            Self::StoppedDisabled => b"RDC-ROT-INTENT-v1\nstopped-disabled\n",
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        [
            Self::RunningEnabled,
            Self::StoppedEnabled,
            Self::StoppedDisabled,
        ]
        .into_iter()
        .find(|intent| bytes == intent.encode())
        .ok_or(RotationDenied)
    }
}

pub(crate) struct IntentStore {
    parent: File,
    uid: u32,
}

impl IntentStore {
    // Fixed installed path; a root helper cannot be directed to another key.
    pub(crate) fn installed() -> Result<Self> {
        if rustix::process::getuid().as_raw() != 0 || rustix::process::geteuid().as_raw() != 0 {
            return Err(RotationDenied);
        }
        Self::at(Path::new(INTENT_PATH), 0)
    }

    fn at(path: &Path, uid: u32) -> Result<Self> {
        let (parent, name) = verified_parent(path, uid)?;
        if name != MARKER || parent.metadata().map_err(|_| RotationDenied)?.mode() & 0o777 != 0o700
        {
            return Err(RotationDenied);
        }
        Ok(Self { parent, uid })
    }

    pub(crate) fn read(&self) -> Result<Option<PriorIntent>> {
        match osfs::statat(&self.parent, MARKER, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(RotationDenied),
            Ok(_) => (),
        }
        let file = read_private_file(&self.parent, MARKER, self.uid)?;
        let mut bytes = Vec::new();
        file.take(64)
            .read_to_end(&mut bytes)
            .map_err(|_| RotationDenied)?;
        PriorIntent::decode(&bytes).map(Some)
    }

    /// No overwrite, no partial named intent. Any error after linking must be
    /// treated as uncertain and recovered; no service mutation may follow it.
    pub(crate) fn create(&self, intent: PriorIntent) -> Result<()> {
        let file = durable_unnamed_file(&self.parent, intent.encode(), self.uid)?;
        link_unnamed_file(&self.parent, MARKER, &file)?;
        self.parent.sync_all().map_err(|_| RotationDenied)?;
        if self.read()? != Some(intent) {
            return Err(RotationDenied);
        }
        Ok(())
    }

    /// Called only after the prior service intent has been restored and there
    /// is no unfinished credential journal.
    pub(crate) fn clear(&self, expected: PriorIntent) -> Result<()> {
        if self.read()? != Some(expected) {
            return Err(RotationDenied);
        }
        osfs::unlinkat(&self.parent, MARKER, AtFlags::empty()).map_err(|_| RotationDenied)?;
        self.parent.sync_all().map_err(|_| RotationDenied)
    }
}

/// All routine lifecycle and package paths fail closed before mutation when a
/// rotation was interrupted. A missing enrollment is not a pending rotation.
pub(crate) fn require_no_rotation() -> Result<()> {
    let private = Path::new(INTENT_PATH).parent().ok_or(RotationDenied)?;
    match std::fs::symlink_metadata(private) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(RotationDenied),
        Ok(_) => (),
    }
    let store = IntentStore::installed()?;
    store.require_clean()
}

impl IntentStore {
    fn require_clean(&self) -> Result<()> {
        use std::os::fd::AsRawFd;
        if self.read()?.is_some() {
            return Err(RotationDenied);
        }
        // Inspect the already pinned directory. Even an orphan journal/stage
        // without an intent marker is a recovery state, not a clean installation.
        let entries = std::fs::read_dir(format!("/proc/self/fd/{}", self.parent.as_raw_fd()))
            .map_err(|_| RotationDenied)?;
        for entry in entries {
            let name = entry.map_err(|_| RotationDenied)?.file_name();
            if name != "control-plane-api-key" && name != ".jdc-rot-lock" {
                return Err(RotationDenied);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn fixture() -> (tempfile::TempDir, IntentStore) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let store = IntentStore::at(&dir.path().join(MARKER), uid).unwrap();
        (dir, store)
    }

    #[test]
    fn maps_only_stable_service_intents() {
        assert_eq!(
            PriorIntent::from_unit("active", "enabled"),
            Ok(PriorIntent::RunningEnabled)
        );
        assert_eq!(
            PriorIntent::from_unit("failed", "enabled"),
            Ok(PriorIntent::StoppedEnabled)
        );
        assert_eq!(
            PriorIntent::from_unit("inactive", "disabled"),
            Ok(PriorIntent::StoppedDisabled)
        );
        assert!(PriorIntent::from_unit("active", "disabled").is_err());
        assert!(PriorIntent::from_unit("activating", "enabled").is_err());
        assert!(PriorIntent::from_unit("inactive", "masked").is_err());
        for intent in [
            PriorIntent::RunningEnabled,
            PriorIntent::StoppedEnabled,
            PriorIntent::StoppedDisabled,
        ] {
            assert_eq!(PriorIntent::decode(intent.encode()), Ok(intent));
            assert_eq!(intent.running(), intent == PriorIntent::RunningEnabled);
            assert_eq!(intent.enabled(), intent != PriorIntent::StoppedDisabled);
        }
    }

    #[test]
    fn intent_is_exclusive_durable_private_and_blocks_routine_operations() {
        let (dir, store) = fixture();
        assert_eq!(store.read(), Ok(None));
        assert!(store.require_clean().is_ok());
        store.create(PriorIntent::StoppedEnabled).unwrap();
        assert_eq!(store.read(), Ok(Some(PriorIntent::StoppedEnabled)));
        let meta = std::fs::metadata(dir.path().join(MARKER)).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
        assert!(store.create(PriorIntent::RunningEnabled).is_err());
        assert!(store.require_clean().is_err());
        assert!(store.clear(PriorIntent::RunningEnabled).is_err());
        assert_eq!(store.read(), Ok(Some(PriorIntent::StoppedEnabled)));
        store.clear(PriorIntent::StoppedEnabled).unwrap();
        assert_eq!(store.read(), Ok(None));
        assert!(store.require_clean().is_ok());
    }

    #[test]
    fn malformed_or_linked_intent_never_opens_routine_gate() {
        let (dir, store) = fixture();
        let marker = dir.path().join(MARKER);
        let outside = tempfile::NamedTempFile::new().unwrap();
        symlink(outside.path(), &marker).unwrap();
        assert!(store.read().is_err());
        assert!(store.create(PriorIntent::StoppedEnabled).is_err());
        assert!(store.require_clean().is_err());
        std::fs::remove_file(&marker).unwrap();
        store.create(PriorIntent::StoppedEnabled).unwrap();
        let alias = dir.path().join("alias");
        std::fs::hard_link(&marker, &alias).unwrap();
        assert!(store.read().is_err());
        assert!(store.clear(PriorIntent::StoppedEnabled).is_err());
        std::fs::remove_file(alias).unwrap();
        std::fs::write(&marker, b"partial intent").unwrap();
        assert!(store.require_clean().is_err());
        assert!(store.clear(PriorIntent::StoppedEnabled).is_err());
        assert!(marker.exists());
    }

    #[test]
    fn orphan_transaction_residue_blocks_routine_gate() {
        let (dir, store) = fixture();
        for entry in [
            ".jdc-rot-journal",
            ".jdc-rot-next",
            ".jdc-rot-stage-00000000000000000000000000000000",
        ] {
            let path = dir.path().join(entry);
            std::fs::write(&path, b"synthetic").unwrap();
            assert!(store.require_clean().is_err());
            std::fs::remove_file(path).unwrap();
        }
        assert!(store.require_clean().is_ok());
    }
}
