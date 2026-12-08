//! Bootstrap the immutable clean-install host layout from the OS installer
//! ACL into admin/SYSTEM-only custody before PKI enrollment. This never
//! launches a service or creates a credential.
use super::*;

pub(super) fn host_pre_enrollment_objects(host: &Path) -> Vec<(PathBuf, bool)> {
    vec![
        (host.to_owned(), true),
        (host.join("RDesktopCommander.InteractionHost.exe"), false),
        (host.join("runtime"), true),
        (host.join("runtime/node.exe"), false),
        (host.join("dist"), true),
        (host.join("dist/interaction-host.bundle.mjs"), false),
    ]
}

fn exact_entries(root: &Path, expected: &[&str]) -> Result<(), IdentityDenied> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root)
        .map_err(|_| IdentityDenied)?
        .take(expected.len() + 1)
    {
        let entry = entry.map_err(|_| IdentityDenied)?;
        if !expected
            .iter()
            .any(|name| entry.file_name() == OsStr::new(name))
        {
            return Err(IdentityDenied);
        }
        found.push(entry.file_name());
    }
    if found.len() != expected.len() {
        return Err(IdentityDenied);
    }
    Ok(())
}

fn verify_tree(host: &Path) -> Result<(), IdentityDenied> {
    exact_entries(
        host,
        &["RDesktopCommander.InteractionHost.exe", "runtime", "dist"],
    )?;
    exact_entries(&host.join("runtime"), &["node.exe"])?;
    exact_entries(&host.join("dist"), &["interaction-host.bundle.mjs"])
}

pub(super) fn bootstrap_host_at(host: &Path) -> Result<(), IdentityDenied> {
    // Ensure no unexpected executable or credential exists *before* opening
    // any object with WRITE_DAC. Include directories in the pinned inventory.
    verify_tree(host)?;
    let admin = Descriptor::parse(RECEIPT_ACL)?;
    let paths = host_pre_enrollment_objects(host);
    let mut pins = Vec::with_capacity(paths.len());
    for (path, directory) in &paths {
        let file = open_host_acl_object(path, *directory)?;
        if !*directory && file.metadata().map_err(|_| IdentityDenied)?.len() == 0 {
            return Err(IdentityDenied);
        }
        if !file_has_acl(&file, &admin).unwrap_or(false) {
            installer_acl::trusted_baseline(&file)?;
        }
        pins.push(file);
    }
    verify_tree(host)?;
    // Changing an inherited read-only DACL to protected admin-only is
    // monotonically restrictive. If interrupted, any changed object stays
    // admin-only and identical re-entry safely finishes the remaining objects.
    for file in &pins {
        if !file_has_acl(file, &admin).unwrap_or(false) {
            set_file_dacl(file, &admin)?;
        }
    }
    for file in &pins {
        if !file_has_acl(file, &admin)? {
            return Err(IdentityDenied);
        }
    }
    verify_tree(host)
}
