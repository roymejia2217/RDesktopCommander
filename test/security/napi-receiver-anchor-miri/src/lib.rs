//! Model the exact synchronous receiver helpers from backend 9.0.0, not FFI.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    struct Receiver {
        value: Mutex<Option<u32>>,
        inline: [u8; 4],
    }

    fn allocation() -> *mut Receiver {
        Box::into_raw(Box::new(Receiver {
            value: Mutex::new(Some(7)),
            inline: *b"ABCD",
        }))
    }

    // These helpers reproduce the exact backend 9.0.0 synchronous codegen
    // (fn.rs:625-631, 669-675). The model assumes a live allocation and a
    // real guard admitting only compatible aliases; those are external FFI
    // conditions tested and reviewed separately.
    #[inline(always)]
    unsafe fn __napi_reborrow_ref<'a, T>(_anchor: &'a (), ptr: *mut T) -> &'a T {
        unsafe { &*ptr }
    }

    #[inline(always)]
    unsafe fn __napi_reborrow_mut<'a, T>(_anchor: &'a (), ptr: *mut T) -> &'a mut T {
        unsafe { &mut *ptr }
    }

    #[test]
    fn anchored_nested_shared_with_live_outer() {
        let ptr = allocation();
        unsafe {
            let outer_anchor = ();
            let outer = __napi_reborrow_ref(&outer_anchor, ptr);
            {
                let nested_anchor = ();
                let nested = __napi_reborrow_ref(&nested_anchor, ptr);
                assert_eq!(*nested.value.lock().unwrap(), Some(7));
            }
            assert_eq!(*outer.value.lock().unwrap(), Some(7));
            drop(Box::from_raw(ptr));
        }
    }

    #[test]
    fn anchored_inline_borrowed_return_with_nested_shared() {
        let ptr = allocation();
        unsafe {
            let outer_anchor = ();
            let outer = __napi_reborrow_ref(&outer_anchor, ptr);
            let converted_later = &outer.inline[..];
            {
                let nested_anchor = ();
                let nested = __napi_reborrow_ref(&nested_anchor, ptr);
                assert_eq!(nested.inline[0], b'A');
            }
            assert_eq!(converted_later, b"ABCD");
            drop(Box::from_raw(ptr));
        }
    }

    #[test]
    fn anchored_exclusive_then_sequential_shared() {
        let ptr = allocation();
        unsafe {
            {
                let exclusive_anchor = ();
                let unique = __napi_reborrow_mut(&exclusive_anchor, ptr);
                *unique.value.get_mut().unwrap() = Some(8);
            }
            {
                let shared_anchor = ();
                let shared = __napi_reborrow_ref(&shared_anchor, ptr);
                assert_eq!(*shared.value.lock().unwrap(), Some(8));
            }
            drop(Box::from_raw(ptr));
        }
    }
}
