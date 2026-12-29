//! Linux-only protected-directory transaction feasibility. NON-SHIPPING.
//! No public service/CLI calls this code. Advisory same-UID locks do not
//! protect against an actively malicious process running as the same UID.
use rustix::fs::{self as osfs, AtFlags, Mode, OFlags, RenameFlags};
use rustix::process::geteuid;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

const LOCK: &str = ".jdc-rot-lock";
const JOURNAL: &str = ".jdc-rot-journal";
const NEXT: &str = ".jdc-rot-next";
const PREFIX: &str = ".jdc-rot-stage-";
const MAX_KEY: usize = 8192;
const MAX_JOURNAL: u64 = 1024;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RotationDenied;
impl std::fmt::Display for RotationDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Local credential transaction denied.")
    }
}
impl std::error::Error for RotationDenied {}
type Result<T> = std::result::Result<T, RotationDenied>;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum RecoveryOutcome {
    PriorFileRestoredProviderUnverified,
    ConfirmedCredentialRetainedProviderUnverified,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum Phase {
    Creating,
    Prepared,
    Committed,
}
impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Prepared => "prepared",
            Self::Committed => "committed",
        }
    }
}

#[derive(Clone)]
struct Journal {
    phase: Phase,
    target: String,
    stage: String,
    old_dev: u64,
    old_ino: u64,
    new_dev: u64,
    new_ino: u64,
}
impl Journal {
    fn encode(&self) -> String {
        format!(
            "JDC-ROT-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.phase.as_str(),
            self.target,
            self.stage,
            self.old_dev,
            self.old_ino,
            self.new_dev,
            self.new_ino
        )
    }
    fn decode(input: &str) -> Result<Self> {
        let lines: Vec<_> = input.lines().collect();
        if lines.len() != 8 || !input.ends_with('\n') || lines[0] != "JDC-ROT-v1" {
            return Err(RotationDenied);
        }
        let phase = match lines[1] {
            "creating" => Phase::Creating,
            "prepared" => Phase::Prepared,
            "committed" => Phase::Committed,
            _ => return Err(RotationDenied),
        };
        let target = lines[2];
        if target.is_empty()
            || target == "."
            || target == ".."
            || target.contains('/')
            || target.contains('\\')
            || target.bytes().any(|b| b < 0x20 || b == 0x7f)
            || target == LOCK
            || target == JOURNAL
            || target == NEXT
            || target.starts_with(PREFIX)
        {
            return Err(RotationDenied);
        }
        let stage = lines[3];
        if !stage.starts_with(PREFIX)
            || stage.len() != PREFIX.len() + 32
            || !stage[PREFIX.len()..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(RotationDenied);
        }
        let read_num = |text: &str| text.parse::<u64>().map_err(|_| RotationDenied);
        Ok(Self {
            phase,
            target: target.to_owned(),
            stage: stage.to_owned(),
            old_dev: read_num(lines[4])?,
            old_ino: read_num(lines[5])?,
            new_dev: read_num(lines[6])?,
            new_ino: read_num(lines[7])?,
        })
    }
}

fn uid() -> Result<u32> {
    let id = geteuid().as_raw();
    if id == 0 {
        return Err(RotationDenied);
    }
    Ok(id)
}

fn trusted_dir(file: &File, current_uid: u32, is_final: bool) -> Result<()> {
    let info = file.metadata().map_err(|_| RotationDenied)?;
    if !info.is_dir() || (info.uid() != 0 && info.uid() != current_uid) {
        return Err(RotationDenied);
    }
    let globally_writable = (info.mode() & 0o022) != 0;
    let root_owned_sticky = !is_final && info.uid() == 0 && (info.mode() & 0o1000) != 0;
    if globally_writable && !root_owned_sticky {
        return Err(RotationDenied);
    }
    if is_final && info.uid() != current_uid {
        return Err(RotationDenied);
    }
    Ok(())
}

pub(crate) fn verified_parent(path: &Path, current_uid: u32) -> Result<(File, String)> {
    if !path.is_absolute() {
        return Err(RotationDenied);
    }
    let leaf = path.file_name().ok_or(RotationDenied)?;
    let name = leaf.to_str().ok_or(RotationDenied)?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\\')
        || name.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        || name == LOCK
        || name == JOURNAL
        || name == NEXT
        || name.starts_with(PREFIX)
    {
        return Err(RotationDenied);
    }
    let parent = path.parent().ok_or(RotationDenied)?;
    let mut dir = File::from(
        osfs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    trusted_dir(&dir, current_uid, false)?;
    let components: Vec<_> = parent.components().collect();
    if components.first() != Some(&Component::RootDir) {
        return Err(RotationDenied);
    }
    let children: Vec<_> = components
        .iter()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(Ok(*name)),
            Component::RootDir => None,
            _ => Some(Err(RotationDenied)),
        })
        .collect::<Result<_>>()?;
    for (index, part) in children.iter().enumerate() {
        dir = File::from(
            osfs::openat(
                &dir,
                *part,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| RotationDenied)?,
        );
        trusted_dir(&dir, current_uid, index + 1 == children.len())?;
    }
    if children.is_empty() {
        trusted_dir(&dir, current_uid, true)?;
    }
    Ok((dir, name.to_owned()))
}

pub(crate) fn read_private_file(dir: &File, name: &str, current_uid: u32) -> Result<File> {
    let f = File::from(
        osfs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let info = f.metadata().map_err(|_| RotationDenied)?;
    if !info.is_file()
        || info.uid() != current_uid
        || info.nlink() != 1
        || (info.mode() & 0o777) != 0o600
        || info.len() == 0
        || info.len() > MAX_KEY as u64
    {
        return Err(RotationDenied);
    }
    Ok(f)
}

fn create_private(dir: &File, name: &str) -> Result<File> {
    let fd = osfs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| RotationDenied)?;
    Ok(File::from(fd))
}

fn open_lock(dir: &File, current_uid: u32) -> Result<File> {
    let descriptor = osfs::openat(
        dir,
        LOCK,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .or_else(|_| {
        osfs::openat(
            dir,
            LOCK,
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
    })
    .map_err(|_| RotationDenied)?;
    let file = File::from(descriptor);
    let info = file.metadata().map_err(|_| RotationDenied)?;
    if !info.is_file()
        || info.uid() != current_uid
        || info.nlink() != 1
        || (info.mode() & 0o777) != 0o600
    {
        return Err(RotationDenied);
    }
    file.try_lock().map_err(|_| RotationDenied)?;
    Ok(file)
}

fn exists(dir: &File, name: &str) -> Result<bool> {
    match osfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(_) => Err(RotationDenied),
    }
}
fn remove(dir: &File, name: &str) -> Result<()> {
    osfs::unlinkat(dir, name, AtFlags::empty()).map_err(|_| RotationDenied)
}
fn sync_dir(dir: &File) -> Result<()> {
    dir.sync_all().map_err(|_| RotationDenied)
}
/// Retire an owned private credential under the same advisory lock used by
/// publication. Reserved transaction names remain denied as ordinary targets.
/// An unfinished/foreign transaction is not silently discarded.
pub(crate) fn retire_owned_credential(target: &Path, current_uid: u32) -> Result<()> {
    let (parent, name) = verified_parent(target, current_uid)?;
    if parent.metadata().map_err(|_| RotationDenied)?.mode() & 0o777 != 0o700 {
        return Err(RotationDenied);
    }
    let _lease = open_lock(&parent, current_uid)?;
    for entry in
        std::fs::read_dir(target.parent().ok_or(RotationDenied)?).map_err(|_| RotationDenied)?
    {
        let entry = entry.map_err(|_| RotationDenied)?;
        let leaf = entry.file_name();
        if leaf != name.as_str() && leaf != LOCK {
            return Err(RotationDenied);
        }
    }
    if exists(&parent, &name)? {
        let file = File::from(
            osfs::openat(
                &parent,
                name.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| RotationDenied)?,
        );
        let info = file.metadata().map_err(|_| RotationDenied)?;
        if !info.is_file()
            || info.uid() != current_uid
            || info.nlink() != 1
            || info.mode() & 0o777 != 0o600
        {
            return Err(RotationDenied);
        }
        remove(&parent, &name)?;
    }
    // The fixed reserved name is handled internally rather than weakening
    // verified_parent's prohibition against user-selected transaction files.
    remove(&parent, LOCK)?;
    sync_dir(&parent)
}

fn rename(dir: &File, src: &str, dest: &str) -> Result<()> {
    osfs::renameat(dir, src, dir, dest).map_err(|_| RotationDenied)
}
fn exchange(dir: &File, a: &str, b: &str) -> Result<()> {
    osfs::renameat_with(dir, a, dir, b, RenameFlags::EXCHANGE).map_err(|_| RotationDenied)
}
fn same_inode(file: &File, dev: u64, ino: u64) -> Result<bool> {
    let m = file.metadata().map_err(|_| RotationDenied)?;
    Ok(m.dev() == dev && m.ino() == ino)
}

/// Initial credential publication is distinct from replacing a registered key.
/// This fixture primitive does not confer operator authorization or start a service.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum InitialPublication {
    DurableProviderUnverified,
    PublicationRequiresInspection,
}

/// Publish only into an existing, private directory and never replace anything.
/// O_TMPFILE keeps the candidate unnamed until its bytes are durable; a crash
/// before publication cannot leave a named plaintext staging file.
pub fn publish_initial_local_file(target: &Path, secret: &mut [u8]) -> Result<InitialPublication> {
    let result = publish_initial_inner(target, secret);
    secret.fill(0);
    result
}

fn publish_initial_inner(target: &Path, secret: &[u8]) -> Result<InitialPublication> {
    publish_initial_as(target, secret, uid()?)
}

// Root use is confined to the distinct-principal enrollment backend. This
// does not relax the public ordinary-user transaction's root denial.
pub(crate) fn publish_root_initial_file(
    target: &Path,
    secret: &mut [u8],
) -> Result<InitialPublication> {
    let result = if geteuid().as_raw() == 0 && rustix::process::getuid().as_raw() == 0 {
        publish_initial_as(target, secret, 0)
    } else {
        Err(RotationDenied)
    };
    secret.fill(0);
    result
}

fn publish_initial_as(
    target: &Path,
    secret: &[u8],
    current_uid: u32,
) -> Result<InitialPublication> {
    if secret.is_empty() || secret.len() > MAX_KEY || secret.iter().any(|b| *b < 0x20 || *b == 0x7f)
    {
        return Err(RotationDenied);
    }
    let (parent, name) = verified_parent(target, current_uid)?;
    if parent.metadata().map_err(|_| RotationDenied)?.mode() & 0o777 != 0o700 {
        return Err(RotationDenied);
    }
    let _lease = open_lock(&parent, current_uid)?;
    if exists(&parent, JOURNAL)? || exists(&parent, NEXT)? || exists(&parent, &name)? {
        return Err(RotationDenied);
    }
    let candidate = durable_unnamed_file(&parent, secret, current_uid)?;
    let info = candidate.metadata().map_err(|_| RotationDenied)?;
    link_unnamed_file(&parent, &name, &candidate)?;
    // After link succeeds, never return a denial that implies no side effect.
    let verified = read_private_file(&parent, &name, current_uid)
        .and_then(|f| same_inode(&f, info.dev(), info.ino()));
    if verified != Ok(true) || sync_dir(&parent).is_err() {
        return Ok(InitialPublication::PublicationRequiresInspection);
    }
    Ok(InitialPublication::DurableProviderUnverified)
}

// The caller validates content and holds the lease on the pinned parent.
pub(crate) fn durable_unnamed_file(dir: &File, bytes: &[u8], current_uid: u32) -> Result<File> {
    let mut candidate = File::from(
        osfs::openat(
            dir,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| RotationDenied)?,
    );
    candidate.write_all(bytes).map_err(|_| RotationDenied)?;
    candidate.sync_all().map_err(|_| RotationDenied)?;
    let info = candidate.metadata().map_err(|_| RotationDenied)?;
    if !info.is_file()
        || info.uid() != current_uid
        || info.nlink() != 0
        || info.mode() & 0o777 != 0o600
        || info.len() != bytes.len() as u64
    {
        return Err(RotationDenied);
    }
    Ok(candidate)
}

pub(crate) fn link_unnamed_file(dir: &File, name: &str, candidate: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    // Linux documents proc-fd publication for unprivileged O_TMPFILE.
    // The source is our still-open descriptor; linkat never replaces a name.
    let source = format!("/proc/self/fd/{}", candidate.as_raw_fd());
    osfs::linkat(
        osfs::CWD,
        source.as_str(),
        dir,
        name,
        AtFlags::SYMLINK_FOLLOW,
    )
    .map_err(|_| RotationDenied)
}

fn read_journal(dir: &File, current_uid: u32) -> Result<Journal> {
    let file = File::from(
        osfs::openat(
            dir,
            JOURNAL,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let meta = file.metadata().map_err(|_| RotationDenied)?;
    if !meta.is_file()
        || meta.uid() != current_uid
        || meta.nlink() != 1
        || (meta.mode() & 0o777) != 0o600
        || meta.len() == 0
        || meta.len() > MAX_JOURNAL
    {
        return Err(RotationDenied);
    }
    let mut input = String::new();
    file.take(MAX_JOURNAL + 1)
        .read_to_string(&mut input)
        .map_err(|_| RotationDenied)?;
    if input.len() > MAX_JOURNAL as usize {
        return Err(RotationDenied);
    }
    Journal::decode(&input)
}
fn write_initial_journal(dir: &File, j: &Journal, current_uid: u32) -> Result<()> {
    let encoded = j.encode();
    if encoded.len() as u64 > MAX_JOURNAL {
        return Err(RotationDenied);
    }
    // Before the exclusive link, a crash cannot leave a partial named journal.
    let journal = durable_unnamed_file(dir, encoded.as_bytes(), current_uid)?;
    link_unnamed_file(dir, JOURNAL, &journal)?;
    sync_dir(dir)
}
fn replace_journal(dir: &File, j: &Journal) -> Result<()> {
    let mut next = create_private(dir, NEXT)?;
    next.write_all(j.encode().as_bytes())
        .map_err(|_| RotationDenied)?;
    next.sync_all().map_err(|_| RotationDenied)?;
    // NEXT and JOURNAL are in the same pinned OS-owned directory.
    rename(dir, NEXT, JOURNAL)?;
    sync_dir(dir)
}
fn cleanup_journal(dir: &File) -> Result<()> {
    if exists(dir, NEXT)? {
        remove(dir, NEXT)?;
    }
    remove(dir, JOURNAL)?;
    sync_dir(dir)
}
fn inspect_stage(dir: &File, stage: &str, current_uid: u32) -> Result<Option<File>> {
    if !exists(dir, stage)? {
        return Ok(None);
    }
    let f = File::from(
        osfs::openat(
            dir,
            stage,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let m = f.metadata().map_err(|_| RotationDenied)?;
    if !m.is_file()
        || m.uid() != current_uid
        || m.nlink() != 1
        || (m.mode() & 0o777) != 0o600
        || m.len() > MAX_KEY as u64
    {
        return Err(RotationDenied);
    }
    Ok(Some(f))
}
fn restore_or_finish(dir: &File, target: &str, uid: u32) -> Result<RecoveryOutcome> {
    let j = read_journal(dir, uid)?;
    if j.target != target {
        return Err(RotationDenied);
    }
    let target_file = read_private_file(dir, target, uid)?;
    let stage_file = inspect_stage(dir, &j.stage, uid)?;
    let old_target = same_inode(&target_file, j.old_dev, j.old_ino)?;
    let new_target = same_inode(&target_file, j.new_dev, j.new_ino)?;
    match j.phase {
        Phase::Creating => {
            if !old_target {
                return Err(RotationDenied);
            }
            if stage_file.is_some() {
                remove(dir, &j.stage)?;
            }
        }
        Phase::Prepared => match stage_file {
            Some(stage) => {
                if old_target && same_inode(&stage, j.new_dev, j.new_ino)? {
                    // Exchange not published, or already reversed.
                } else if new_target && same_inode(&stage, j.old_dev, j.old_ino)? {
                    exchange(dir, &j.stage, target)?;
                    sync_dir(dir)?;
                } else {
                    // Never guess after an unknown external mutation.
                    return Err(RotationDenied);
                }
                remove(dir, &j.stage)?;
            }
            // Recovery may have removed the stage and crashed before removing
            // the journal. Only the verified original inode suffices here.
            None if old_target && !new_target => {}
            None => return Err(RotationDenied),
        },
        Phase::Committed => {
            // The authenticated confirmation was durably recorded already.
            // After a crash during cleanup we must NOT revert the current key.
            if !new_target {
                return Err(RotationDenied);
            }
            if let Some(stage) = stage_file {
                if !same_inode(&stage, j.old_dev, j.old_ino)? {
                    return Err(RotationDenied);
                }
                remove(dir, &j.stage)?;
            }
            sync_dir(dir)?;
            cleanup_journal(dir)?;
            return Ok(RecoveryOutcome::ConfirmedCredentialRetainedProviderUnverified);
        }
    }
    sync_dir(dir)?;
    cleanup_journal(dir)?;
    Ok(RecoveryOutcome::PriorFileRestoredProviderUnverified)
}

const MANAGED_KEY: &str = "/etc/rdc/tunnel/private/control-plane-api-key";
const MANAGED_INTENT: &str = ".rdc-rotation-intent";

#[derive(Clone, Copy)]
enum RotationAuthority {
    Ordinary(u32),
    ManagedRoot,
}

impl RotationAuthority {
    fn checked_uid(self) -> Result<u32> {
        match self {
            Self::Ordinary(expected) if uid()? == expected => Ok(expected),
            Self::ManagedRoot
                if geteuid().as_raw() == 0 && rustix::process::getuid().as_raw() == 0 =>
            {
                Ok(0)
            }
            _ => Err(RotationDenied),
        }
    }

    fn parent(self, target: &Path) -> Result<(File, String)> {
        let (parent, name) = verified_parent(target, self.checked_uid()?)?;
        if matches!(self, Self::ManagedRoot)
            && parent.metadata().map_err(|_| RotationDenied)?.mode() & 0o7777 != 0o700
        {
            return Err(RotationDenied);
        }
        Ok((parent, name))
    }
}

/// A clean file is not proof of provider acceptance. Pending means only that
/// a transaction journal exists and its private directory is accounted for.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum ManagedCredentialState {
    Clean,
    Pending,
}

fn inspect_managed_locked(dir: &File, target: &str) -> Result<ManagedCredentialState> {
    use std::os::fd::AsRawFd;
    read_private_file(dir, target, 0)?;
    let journal = if exists(dir, JOURNAL)? {
        let journal = read_journal(dir, 0)?;
        if journal.target != target {
            return Err(RotationDenied);
        }
        inspect_stage(dir, &journal.stage, 0)?;
        // A crash writing NEXT may leave it empty or partial. It cannot be
        // interpreted as authority: recovery uses only the committed journal.
        if let Some(next) = inspect_stage(dir, NEXT, 0)? {
            if next.metadata().map_err(|_| RotationDenied)?.len() > MAX_JOURNAL {
                return Err(RotationDenied);
            }
        }
        Some(journal)
    } else {
        None
    };
    // Only these fixed transaction files may coexist with the credential.
    // Enumerate the pinned descriptor, not a separately resolved pathname.
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .map_err(|_| RotationDenied)?;
    for entry in entries {
        let name = entry.map_err(|_| RotationDenied)?.file_name();
        if name == target || name == LOCK || name == MANAGED_INTENT {
            if name == MANAGED_INTENT {
                read_private_file(dir, MANAGED_INTENT, 0)?;
            }
            continue;
        }
        if journal
            .as_ref()
            .is_some_and(|j| name == JOURNAL || name == NEXT || name == j.stage.as_str())
        {
            continue;
        }
        return Err(RotationDenied);
    }
    Ok(if journal.is_some() {
        ManagedCredentialState::Pending
    } else {
        ManagedCredentialState::Clean
    })
}

fn inspect_managed_at(target: &Path) -> Result<ManagedCredentialState> {
    let (dir, name) = RotationAuthority::ManagedRoot.parent(target)?;
    let _lease = open_lock(&dir, 0)?;
    inspect_managed_locked(&dir, &name)
}

pub(crate) fn inspect_managed_credential() -> Result<ManagedCredentialState> {
    inspect_managed_at(Path::new(MANAGED_KEY))
}

fn recover_managed_at(target: &Path) -> Result<Option<RecoveryOutcome>> {
    let (dir, name) = RotationAuthority::ManagedRoot.parent(target)?;
    let _lease = open_lock(&dir, 0)?;
    match inspect_managed_locked(&dir, &name)? {
        ManagedCredentialState::Clean => Ok(None),
        ManagedCredentialState::Pending => {
            let outcome = restore_or_finish(&dir, &name, 0)?;
            if inspect_managed_locked(&dir, &name)? != ManagedCredentialState::Clean {
                return Err(RotationDenied);
            }
            Ok(Some(outcome))
        }
    }
}

pub(crate) fn recover_managed_credential() -> Result<Option<RecoveryOutcome>> {
    recover_managed_at(Path::new(MANAGED_KEY))
}

/// Fixed-path, root-only adapter. The installed operator's authorization
/// and authenticated provider evidence remain the caller's responsibility.
pub(crate) struct ManagedCredentialRotation(LocalFileRotation);

impl ManagedCredentialRotation {
    pub(crate) fn begin(secret: &mut [u8]) -> Result<Self> {
        Self::begin_at(Path::new(MANAGED_KEY), secret)
    }

    fn begin_at(target: &Path, secret: &mut [u8]) -> Result<Self> {
        let result = LocalFileRotation::begin_inner(target, secret, RotationAuthority::ManagedRoot)
            .map(Self);
        secret.fill(0);
        result
    }

    pub(crate) fn publish(&mut self) -> Result<()> {
        self.0.publish()
    }

    pub(crate) fn confirm(&mut self) -> Result<()> {
        self.0.confirm()
    }

    pub(crate) fn rollback(&mut self) -> Result<()> {
        self.0.rollback()
    }
}

/// Handle-based Linux file transaction, isolated from operator CLI and MCP.
///
/// Nothing here authenticates the installed systemd unit, provider identity,
/// or UI caller. A privileged product adapter MUST supply that authority
/// before calling this primitive. Passing an absolute path isn't authority.
pub struct LocalFileRotation {
    authority: RotationAuthority,
    parent: File,
    _lease: File,
    target: String,
    j: Journal,
    published: bool,
    terminal: bool,
}
impl LocalFileRotation {
    /// Prepare a private candidate and a durable journal *before* publishing.
    /// The borrowed byte slice is always best-effort erased before returning.
    pub fn begin(target: &Path, secret: &mut [u8]) -> Result<Self> {
        let result = uid()
            .and_then(|uid| Self::begin_inner(target, secret, RotationAuthority::Ordinary(uid)));
        secret.fill(0);
        result
    }
    fn begin_inner(target: &Path, secret: &[u8], authority: RotationAuthority) -> Result<Self> {
        if secret.is_empty()
            || secret.len() > MAX_KEY
            || secret.iter().any(|b| *b < 0x20 || *b == 0x7f)
        {
            return Err(RotationDenied);
        }
        let current_uid = authority.checked_uid()?;
        let (parent, target) = authority.parent(target)?;
        let lease = open_lock(&parent, current_uid)?;
        if matches!(authority, RotationAuthority::ManagedRoot) {
            if inspect_managed_locked(&parent, &target)? != ManagedCredentialState::Clean {
                return Err(RotationDenied);
            }
        } else if exists(&parent, JOURNAL)? || exists(&parent, NEXT)? {
            return Err(RotationDenied);
        }
        let prior = read_private_file(&parent, &target, current_uid)?;
        let old = prior.metadata().map_err(|_| RotationDenied)?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| RotationDenied)?;
        let mut stage = String::from(PREFIX);
        for b in nonce {
            stage.push_str(&format!("{b:02x}"));
        }
        let mut journal = Journal {
            phase: Phase::Creating,
            target: target.clone(),
            stage: stage.clone(),
            old_dev: old.dev(),
            old_ino: old.ino(),
            new_dev: 0,
            new_ino: 0,
        };
        // Crash before stage creation leaves no extra plaintext candidate.
        write_initial_journal(&parent, &journal, current_uid)?;
        let mut f = create_private(&parent, &stage)?;
        f.write_all(secret).map_err(|_| RotationDenied)?;
        f.sync_all().map_err(|_| RotationDenied)?;
        let info = f.metadata().map_err(|_| RotationDenied)?;
        if info.uid() != current_uid
            || info.nlink() != 1
            || (info.mode() & 0o777) != 0o600
            || info.len() != secret.len() as u64
        {
            return Err(RotationDenied);
        }
        journal.new_dev = info.dev();
        journal.new_ino = info.ino();
        journal.phase = Phase::Prepared;
        replace_journal(&parent, &journal)?;
        Ok(Self {
            authority,
            parent,
            _lease: lease,
            target,
            j: journal,
            published: false,
            terminal: false,
        })
    }

    /// Atomically swap the old/new inode in the pinned parent directory.
    /// This is NOT a provider-authenticated service handover.
    pub fn publish(&mut self) -> Result<()> {
        if self.terminal || self.published {
            return Err(RotationDenied);
        }
        let current_uid = self.authority.checked_uid()?;
        let old = read_private_file(&self.parent, &self.target, current_uid)?;
        let new = read_private_file(&self.parent, &self.j.stage, current_uid)?;
        if !same_inode(&old, self.j.old_dev, self.j.old_ino)?
            || !same_inode(&new, self.j.new_dev, self.j.new_ino)?
        {
            return Err(RotationDenied);
        }
        exchange(&self.parent, &self.j.stage, &self.target)?;
        self.published = true;
        sync_dir(&self.parent)
    }

    /// Called ONLY after the operator adapter independently witnesses fresh
    /// authenticated control-plane polling and verifies the registered target.
    pub fn confirm(&mut self) -> Result<()> {
        if self.terminal || !self.published {
            return Err(RotationDenied);
        }
        let current_uid = self.authority.checked_uid()?;
        let target = read_private_file(&self.parent, &self.target, current_uid)?;
        let old = read_private_file(&self.parent, &self.j.stage, current_uid)?;
        if !same_inode(&target, self.j.new_dev, self.j.new_ino)?
            || !same_inode(&old, self.j.old_dev, self.j.old_ino)?
        {
            return Err(RotationDenied);
        }
        let mut committed = self.j.clone();
        committed.phase = Phase::Committed;
        replace_journal(&self.parent, &committed)?;
        self.j = committed;
        remove(&self.parent, &self.j.stage)?;
        sync_dir(&self.parent)?;
        cleanup_journal(&self.parent)?;
        self.terminal = true;
        Ok(())
    }

    /// Restore the prior inode after a failed provider authentication.
    /// Recovery does not prove that the previous provider key is still valid.
    pub fn rollback(&mut self) -> Result<()> {
        if self.terminal {
            return Err(RotationDenied);
        }
        match restore_or_finish(&self.parent, &self.target, self.authority.checked_uid()?)? {
            RecoveryOutcome::PriorFileRestoredProviderUnverified => {
                self.terminal = true;
                Ok(())
            }
            RecoveryOutcome::ConfirmedCredentialRetainedProviderUnverified => Err(RotationDenied),
        }
    }
}

/// Explicit, exclusive local crash recovery. Does not invoke a service or
/// claim that any credential has been accepted by the provider.
pub fn recover_local_file(target: &Path) -> Result<RecoveryOutcome> {
    let current_uid = uid()?;
    let (dir, name) = verified_parent(target, current_uid)?;
    let _lock = open_lock(&dir, current_uid)?;
    restore_or_finish(&dir, &name, current_uid)
}

#[cfg(test)]
mod retirement_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf, u32) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = dir.path().join("control-plane-api-key");
        let uid = geteuid().as_raw();
        let (parent, name) = verified_parent(&key, uid).unwrap();
        let mut file = create_private(&parent, &name).unwrap();
        file.write_all(b"synthetic-key").unwrap();
        (dir, key, uid)
    }

    #[test]
    fn managed_rotation_refuses_ordinary_principal_without_retaining_input() {
        if geteuid().as_raw() == 0 {
            return;
        }
        let mut candidate = b"synthetic-candidate".to_vec();
        assert!(ManagedCredentialRotation::begin(&mut candidate).is_err());
        assert!(candidate.iter().all(|&byte| byte == 0));
        assert!(inspect_managed_credential().is_err());
        assert!(recover_managed_credential().is_err());
    }

    #[test]
    #[ignore = "requires explicit disposable hosted root fixture"]
    fn root_fixture_managed_rotation_recovers_confirms_and_rejects_unknown_custody() {
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        assert_eq!(geteuid().as_raw(), 0);
        assert_eq!(rustix::process::getuid().as_raw(), 0);
        // This test never uses the installed key path. Only the private,
        // absolute path constructor is exercised against disposable data.
        let (dir, key, _) = fixture();
        let prior = std::fs::metadata(&key).unwrap().ino();
        let mut forbidden = b"synthetic-forbidden".to_vec();
        assert!(LocalFileRotation::begin(&key, &mut forbidden).is_err());
        assert!(forbidden.iter().all(|&byte| byte == 0));
        assert!(recover_local_file(&key).is_err());
        assert_eq!(inspect_managed_at(&key), Ok(ManagedCredentialState::Clean));
        assert_eq!(recover_managed_at(&key), Ok(None));
        assert_eq!(std::fs::metadata(&key).unwrap().ino(), prior);

        let (parent, _) = verified_parent(&key, 0).unwrap();
        let mut intent = create_private(&parent, MANAGED_INTENT).unwrap();
        intent.write_all(b"synthetic-intent").unwrap();
        intent.sync_all().unwrap();
        drop(intent);

        let mut candidate = b"synthetic-candidate".to_vec();
        let mut prepared = ManagedCredentialRotation::begin_at(&key, &mut candidate).unwrap();
        assert!(candidate.iter().all(|&byte| byte == 0));
        assert!(inspect_managed_at(&key).is_err()); // exclusive lease
        prepared.publish().unwrap();
        assert_eq!(std::fs::read(&key).unwrap(), b"synthetic-candidate");
        prepared.rollback().unwrap();
        drop(prepared);
        assert_eq!(std::fs::metadata(&key).unwrap().ino(), prior);
        assert_eq!(std::fs::read(&key).unwrap(), b"synthetic-key");

        let mut candidate = b"synthetic-recovery".to_vec();
        let mut prepared = ManagedCredentialRotation::begin_at(&key, &mut candidate).unwrap();
        prepared.publish().unwrap();
        drop(prepared); // crash after exchange, before confirmation
        create_private(&parent, NEXT).unwrap(); // crash while creating NEXT
        assert_eq!(
            inspect_managed_at(&key),
            Ok(ManagedCredentialState::Pending)
        );
        assert_eq!(
            recover_managed_at(&key),
            Ok(Some(RecoveryOutcome::PriorFileRestoredProviderUnverified))
        );
        assert_eq!(std::fs::metadata(&key).unwrap().ino(), prior);
        assert!(!dir.path().join(NEXT).exists());

        let mut candidate = b"synthetic-confirmed".to_vec();
        let mut prepared = ManagedCredentialRotation::begin_at(&key, &mut candidate).unwrap();
        prepared.publish().unwrap();
        prepared.confirm().unwrap();
        drop(prepared);
        assert_eq!(recover_managed_at(&key), Ok(None));
        assert_eq!(std::fs::read(&key).unwrap(), b"synthetic-confirmed");
        // A committed journal is the durable decision point. Crash before
        // deleting the prior stage must retain the authenticated candidate.
        let mut candidate = b"synthetic-durable-confirmation".to_vec();
        let mut prepared = ManagedCredentialRotation::begin_at(&key, &mut candidate).unwrap();
        prepared.publish().unwrap();
        let mut committed = prepared.0.j.clone();
        committed.phase = Phase::Committed;
        replace_journal(&prepared.0.parent, &committed).unwrap();
        drop(prepared);
        assert_eq!(
            recover_managed_at(&key),
            Ok(Some(
                RecoveryOutcome::ConfirmedCredentialRetainedProviderUnverified
            ))
        );
        assert_eq!(
            std::fs::read(&key).unwrap(),
            b"synthetic-durable-confirmation"
        );
        assert_eq!(recover_managed_at(&key), Ok(None));
        assert_eq!(
            std::fs::read(dir.path().join(MANAGED_INTENT)).unwrap(),
            b"synthetic-intent"
        );

        let residue = dir.path().join(format!("{PREFIX}{}", "a".repeat(32)));
        create_private(&parent, residue.file_name().unwrap().to_str().unwrap()).unwrap();
        assert!(inspect_managed_at(&key).is_err());
        assert!(recover_managed_at(&key).is_err());
        assert!(residue.exists());
        std::fs::remove_file(residue).unwrap();

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(inspect_managed_at(&key).is_err());
        assert!(recover_managed_at(&key).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::remove_file(&key).unwrap();
        symlink(outside.path(), &key).unwrap();
        assert!(inspect_managed_at(&key).is_err());
        assert!(recover_managed_at(&key).is_err());
        assert!(outside.path().is_file());
    }

    #[test]
    fn journal_is_private_complete_and_exclusively_published() {
        let (dir, key, uid) = fixture();
        let (parent, name) = verified_parent(&key, uid).unwrap();
        let _lease = open_lock(&parent, uid).unwrap();
        let old = read_private_file(&parent, &name, uid)
            .unwrap()
            .metadata()
            .unwrap();
        let mut journal = Journal {
            phase: Phase::Creating,
            target: name,
            stage: format!("{PREFIX}{}", "a".repeat(32)),
            old_dev: old.dev(),
            old_ino: old.ino(),
            new_dev: 0,
            new_ino: 0,
        };
        // An interrupted write before link cannot create a named journal.
        let unpublished = durable_unnamed_file(&parent, b"partial", uid).unwrap();
        assert!(!dir.path().join(JOURNAL).exists());
        drop(unpublished);
        assert!(!dir.path().join(JOURNAL).exists());
        write_initial_journal(&parent, &journal, uid).unwrap();
        let path = dir.path().join(JOURNAL);
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        let original = journal.encode();
        assert_eq!(read_journal(&parent, uid).unwrap().encode(), original);
        journal.stage = format!("{PREFIX}{}", "b".repeat(32));
        assert!(write_initial_journal(&parent, &journal, uid).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    }

    #[test]
    fn retirement_removes_credential_and_reserved_lock_without_relaxing_input_guard() {
        let (dir, key, uid) = fixture();
        let (parent, _) = verified_parent(&key, uid).unwrap();
        drop(open_lock(&parent, uid).unwrap());
        assert!(verified_parent(&dir.path().join(LOCK), uid).is_err());
        retire_owned_credential(&key, uid).unwrap();
        assert!(!key.exists());
        assert!(!dir.path().join(LOCK).exists());
        // A retry after completed retirement is safe.
        retire_owned_credential(&key, uid).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn retirement_refuses_busy_or_unfinished_transaction_before_removing_key() {
        let (dir, key, uid) = fixture();
        let (parent, _) = verified_parent(&key, uid).unwrap();
        let busy = open_lock(&parent, uid).unwrap();
        assert!(retire_owned_credential(&key, uid).is_err());
        assert!(key.is_file());
        drop(busy);
        std::fs::write(
            dir.path().join(JOURNAL),
            b"synthetic incomplete transaction",
        )
        .unwrap();
        assert!(retire_owned_credential(&key, uid).is_err());
        assert!(key.is_file());
        assert!(dir.path().join(JOURNAL).exists());
    }

    #[test]
    fn retirement_refuses_replaced_key_or_lock() {
        let (dir, key, uid) = fixture();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::remove_file(&key).unwrap();
        symlink(outside.path(), &key).unwrap();
        assert!(retire_owned_credential(&key, uid).is_err());
        assert!(outside.path().is_file());
        std::fs::remove_file(&key).unwrap();
        let lock = dir.path().join(LOCK);
        std::fs::remove_file(&lock).unwrap();
        symlink(outside.path(), lock).unwrap();
        assert!(retire_owned_credential(&key, uid).is_err());
        assert!(outside.path().is_file());
    }
}
