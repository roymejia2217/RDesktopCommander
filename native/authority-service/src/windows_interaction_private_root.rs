//! Native machine-private custody under the OS ProgramData known folder.
//! Program Files remains readable for installed executables; no private
//! ownership receipt relies on locking down the whole application directory.
use super::*;
use std::{ffi::OsString, os::windows::ffi::OsStringExt};
use windows_sys::Win32::{
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath, KF_FLAG_DEFAULT},
};

pub(super) struct MachinePrivateRoot {
    path: PathBuf,
    _parent: File,
    _root: File,
}
impl MachinePrivateRoot {
    pub(super) fn common_appdata() -> Result<PathBuf, IdentityDenied> {
        struct OwnedKnownPath(*mut u16);
        impl Drop for OwnedKnownPath {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { CoTaskMemFree(self.0.cast()) };
                }
            }
        }
        let mut raw = ptr::null_mut();
        if unsafe {
            SHGetKnownFolderPath(
                &FOLDERID_ProgramData,
                KF_FLAG_DEFAULT as u32,
                ptr::null_mut(),
                &mut raw,
            )
        } < 0
            || raw.is_null()
        {
            return Err(IdentityDenied);
        }
        let holder = OwnedKnownPath(raw);
        let mut len = 0usize;
        while len < 32768 && unsafe { *holder.0.add(len) } != 0 {
            len += 1;
        }
        if len == 0 || len == 32768 {
            return Err(IdentityDenied);
        }
        let root = PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(holder.0, len)
        }));
        if !root.is_absolute() || root.file_name().is_none() {
            return Err(IdentityDenied);
        }
        let _pinned = crate::windows_interaction_authorization::open_pinned(&root, true)?;
        Ok(root)
    }
    pub(super) fn product_path() -> Result<PathBuf, IdentityDenied> {
        Ok(Self::common_appdata()?
            .join("RDesktopCommander")
            .join("ComputerUse"))
    }
    pub(super) fn create_dir_admin(path: &Path) -> Result<(), IdentityDenied> {
        enrollment::absent(path)?;
        enrollment::new_dir(path)
    }
    pub(super) fn existing() -> Result<Option<Self>, IdentityDenied> {
        let path = Self::product_path()?;
        let parent = path.parent().ok_or(IdentityDenied)?;
        if enrollment::absent(parent).is_ok() {
            return Ok(None);
        }
        let parent_pin = enrollment::admin_pin(parent, true)?;
        if enrollment::absent(&path).is_ok() {
            return Ok(None);
        }
        let root_pin = enrollment::admin_pin(&path, true)?;
        Ok(Some(Self {
            path,
            _parent: parent_pin,
            _root: root_pin,
        }))
    }
    pub(super) fn prepare() -> Result<Self, IdentityDenied> {
        if let Some(existing) = Self::existing()? {
            return Ok(existing);
        }
        let path = Self::product_path()?;
        let parent = path.parent().ok_or(IdentityDenied)?;
        if enrollment::absent(parent).is_ok() {
            Self::create_dir_admin(parent)?;
        } else {
            enrollment::admin_pin(parent, true)?;
        }
        if enrollment::absent(&path).is_ok() {
            Self::create_dir_admin(&path)?;
        }
        Self::existing()?.ok_or(IdentityDenied)
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
    pub(super) fn retire_empty_directory(path: &Path) -> Result<(), IdentityDenied> {
        let _directory = enrollment::admin_pin(path, true)?;
        if fs::read_dir(path)
            .map_err(|_| IdentityDenied)?
            .next()
            .is_some()
        {
            return Err(IdentityDenied);
        }
        drop(_directory);
        let pinned = enrollment::delete_pin(path, true)?;
        delete_receipt(pinned)?;
        enrollment::absent(path)
    }
    pub(super) fn retire_if_empty(self) -> Result<(), IdentityDenied> {
        let path = self.path.clone();
        let parent = path.parent().ok_or(IdentityDenied)?.to_owned();
        drop(self);
        Self::retire_empty_directory(&path)?;
        // The parent may contain unrelated, separately owned application
        // state. Retire it only if it is exactly empty, never recursively.
        if fs::read_dir(&parent)
            .map_err(|_| IdentityDenied)?
            .next()
            .is_none()
        {
            Self::retire_empty_directory(&parent)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn product_private_receipt_path_uses_os_known_folder_not_program_files_or_env() {
        let root = MachinePrivateRoot::product_path().unwrap();
        assert_eq!(root.file_name().unwrap(), "ComputerUse");
        assert_eq!(
            root.parent().unwrap().file_name().unwrap(),
            "RDesktopCommander"
        );
        assert!(root.is_absolute());
        assert!(!root.to_string_lossy().contains("Program Files"));
    }
    #[test]
    #[ignore = "disposable admin-only Windows ProgramData namespace creation and exact cleanup"]
    fn native_programdata_private_receipts_have_fixed_acl_and_no_directory_residue() {
        let base = MachinePrivateRoot::common_appdata().unwrap();
        let disposable = base.join(format!("RDC-PrivateTest-{}", random_instance().unwrap()));
        assert!(!disposable.exists());
        MachinePrivateRoot::create_dir_admin(&disposable).unwrap();
        let child = disposable.join("ComputerUse");
        MachinePrivateRoot::create_dir_admin(&child).unwrap();
        assert!(enrollment::admin_pin(&child, true).is_ok());
        assert!(enrollment::admin_pin(&disposable, true).is_ok());
        MachinePrivateRoot::retire_empty_directory(&child).unwrap();
        MachinePrivateRoot::retire_empty_directory(&disposable).unwrap();
        assert!(!disposable.exists());
        println!("WINDOWS_NATIVE_PROGRAMDATA_PRIVATE_ROOT_LIFECYCLE_PASS_NONRELEASE");
    }
}
