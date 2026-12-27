#![cfg(target_os = "linux")]
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use tempfile::TempDir;
use tunnel_local_rotation::{publish_initial_local_file, InitialPublication, LocalFileRotation};

const KEY: &[u8] = b"synthetic-first-run-key";
fn folder() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}
#[test]
fn initial_publish_is_durable_private_and_compatible_with_rotation() {
    let dir = folder();
    let target = dir.path().join("runtime.key");
    let mut key = KEY.to_vec();
    assert_eq!(
        publish_initial_local_file(&target, &mut key).unwrap(),
        InitialPublication::DurableProviderUnverified
    );
    assert!(key.iter().all(|b| *b == 0));
    assert_eq!(fs::read(&target).unwrap(), KEY);
    let info = fs::metadata(&target).unwrap();
    assert_eq!(info.mode() & 0o777, 0o600);
    assert_eq!(info.nlink(), 1);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    let mut second = b"synthetic-rotation-key".to_vec();
    let mut rotation = LocalFileRotation::begin(&target, &mut second).unwrap();
    rotation.publish().unwrap();
    rotation.rollback().unwrap();
    assert_eq!(fs::read(&target).unwrap(), KEY);
}
#[test]
fn initial_publish_never_overwrites_existing_file_or_symlink() {
    let dir = folder();
    let target = dir.path().join("runtime.key");
    fs::write(&target, b"existing").unwrap();
    let mut input = KEY.to_vec();
    assert!(publish_initial_local_file(&target, &mut input).is_err());
    assert!(input.iter().all(|b| *b == 0));
    assert_eq!(fs::read(&target).unwrap(), b"existing");
    let second = dir.path().join("second.key");
    std::os::unix::fs::symlink(&target, &second).unwrap();
    assert!(publish_initial_local_file(&second, &mut KEY.to_vec()).is_err());
    assert!(fs::symlink_metadata(&second).unwrap().is_symlink());
}
#[test]
fn initial_publish_rejects_invalid_input_insecure_directory_and_pending_journal() {
    let dir = folder();
    let target = dir.path().join("runtime.key");
    for mut key in [vec![], vec![b'a'; 8193], b"key\n".to_vec()] {
        assert!(publish_initial_local_file(&target, &mut key).is_err());
        assert!(key.iter().all(|b| *b == 0));
        assert!(!target.exists());
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(publish_initial_local_file(&target, &mut KEY.to_vec()).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join(".jdc-rot-journal"), b"pending").unwrap();
    assert!(publish_initial_local_file(&target, &mut KEY.to_vec()).is_err());
    assert!(!target.exists());
}

#[test]
fn competing_initial_writers_cannot_replace_the_winner() {
    use std::sync::{Arc, Barrier};
    let dir = folder();
    let target = dir.path().join("runtime.key");
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = [
        b"synthetic-first".as_slice(),
        b"synthetic-second".as_slice(),
    ]
    .into_iter()
    .map(|bytes| {
        let target = target.clone();
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            let mut candidate = bytes.to_vec();
            barrier.wait();
            let result = publish_initial_local_file(&target, &mut candidate);
            assert!(candidate.iter().all(|b| *b == 0));
            (result, bytes)
        })
    })
    .collect();
    let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = outcomes
        .iter()
        .filter(|(r, _)| *r == Ok(InitialPublication::DurableProviderUnverified))
        .collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(fs::read(target).unwrap(), winners[0].1);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}
