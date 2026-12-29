#![cfg(windows)]

use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr, slice};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE},
    System::LibraryLoader::{
        FindResourceW, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LoadLibraryExW,
        LoadResource, LockResource, SizeofResource,
    },
};

struct ResourceImage(HMODULE);

impl Drop for ResourceImage {
    fn drop(&mut self) {
        // SAFETY: this handle was returned by LoadLibraryExW and is owned here.
        unsafe { FreeLibrary(self.0) };
    }
}

impl ResourceImage {
    fn bytes(&self, kind: u16, id: u16) -> &[u8] {
        // SAFETY: the numeric arguments use the Win32 MAKEINTRESOURCE convention.
        // The resource memory stays valid for the lifetime of this loaded image.
        unsafe {
            let resource = FindResourceW(
                self.0,
                id as usize as *const u16,
                kind as usize as *const u16,
            );
            assert!(!resource.is_null(), "missing PE resource {kind}/{id}");
            let size = SizeofResource(self.0, resource) as usize;
            assert!(size > 0);
            let loaded = LoadResource(self.0, resource);
            assert!(!loaded.is_null());
            let data = LockResource(loaded);
            assert!(!data.is_null());
            slice::from_raw_parts(data.cast::<u8>(), size)
        }
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
}

#[test]
fn executable_contains_all_governed_icon_frames() {
    let executable: Vec<u16> = OsStr::new(env!("CARGO_BIN_EXE_jdc-tunnel-operator-ui"))
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: the path is NUL-terminated. Data/image resource flags prevent
    // execution of the tested executable and its entry point.
    let module = unsafe {
        LoadLibraryExW(
            executable.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        )
    };
    assert!(!module.is_null(), "could not load executable resources");
    let image = ResourceImage(module);
    let ico = include_bytes!("../../../branding/exports/windows/rdc-app-icon.ico");
    let group = image.bytes(14, 1); // RT_GROUP_ICON, resource ID 1.
    assert_eq!(&ico[..4], &[0, 0, 1, 0]);
    assert_eq!(&group[..4], &[0, 0, 1, 0]);
    let count = u16_at(ico, 4) as usize;
    assert_eq!(count, 7);
    assert_eq!(u16_at(group, 4) as usize, count);
    assert_eq!(group.len(), 6 + 14 * count);
    for i in 0..count {
        let source = 6 + 16 * i;
        let linked = 6 + 14 * i;
        assert_eq!(&group[linked..linked + 2], &ico[source..source + 2]);
        let length = u32_at(ico, source + 8);
        let offset = u32_at(ico, source + 12);
        let id = u16_at(group, linked + 12);
        assert_eq!(u32_at(group, linked + 8), length);
        assert_eq!(image.bytes(3, id), &ico[offset..offset + length]); // RT_ICON
    }
}
