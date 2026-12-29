//! Non-release receiver ownership fixture for #124; no application authority.
use napi::bindgen_prelude::{Function, Result};
use napi_derive::napi;
use std::sync::atomic::{AtomicU32, Ordering};

static TRACKED_DROPS: AtomicU32 = AtomicU32::new(0);

#[napi]
pub struct ReceiverFixture {
    value: u32,
    tracked: bool,
}

impl Drop for ReceiverFixture {
    fn drop(&mut self) {
        if self.tracked {
            TRACKED_DROPS.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[napi]
impl ReceiverFixture {
    #[napi(constructor)]
    pub fn new(value: u32, tracked: bool) -> Self {
        Self { value, tracked }
    }

    #[napi]
    pub fn read(&self) -> u32 {
        self.value
    }

    #[napi]
    pub fn write(&mut self, value: u32) {
        self.value = value;
    }

    #[napi]
    pub fn compare(&self, other: &ReceiverFixture) -> bool {
        self.value == other.value
    }

    // The receiver must remain usable after nested JS method entry and GC.
    #[napi]
    pub fn read_after_callback(&self, callback: Function<'_, (), ()>) -> Result<u32> {
        callback.call(())?;
        Ok(self.value)
    }

    #[napi]
    pub fn write_after_callback(
        &mut self,
        value: u32,
        callback: Function<'_, (), ()>,
    ) -> Result<u32> {
        callback.call(())?;
        self.value = value;
        Ok(self.value)
    }

    // Deliberately owned return, not the historical hypothetical inline borrow.
    #[napi]
    pub fn owned_values(&self) -> Vec<String> {
        vec![self.value.to_string(), "RDC-OWNED-SECOND".to_owned()]
    }
}

#[napi]
pub struct OtherFixture {
    value: u32,
}

#[napi]
impl OtherFixture {
    #[napi(constructor)]
    pub fn new(value: u32) -> Self {
        Self { value }
    }

    #[napi]
    pub fn read(&self) -> u32 {
        self.value
    }
}

#[napi]
pub fn tracked_drop_count() -> u32 {
    TRACKED_DROPS.load(Ordering::SeqCst)
}

#[napi]
pub fn probe_null_native_borrow(mutable: bool) -> Result<()> {
    // No Rust reference is constructed or dereferenced from a null pointer.
    let guard = napi::bindgen_prelude::acquire_native_borrow(
        std::ptr::null_mut::<ReceiverFixture>(),
        mutable,
    )?;
    drop(guard);
    Ok(())
}
