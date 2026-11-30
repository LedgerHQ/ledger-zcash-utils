//! The mobile binding caps the Rayon global pool on its first call.
//!
//! Kept in its own test binary: the pool is process-global and is built by the
//! first Rayon user, so any other test in the process could win that race.

use std::ffi::{CStr, CString};

use zcash_ffi_mobile::*;

#[test]
fn the_first_call_caps_the_decryption_pool_at_two_threads() {
    let url = CString::new("http://127.0.0.1:1").unwrap();
    let mut out = std::ptr::null_mut();
    // An unreachable endpoint: the call fails, but only after the runtime exists.
    let status = unsafe { zcash_get_chain_tip(url.as_ptr(), &mut out) };
    assert_eq!(status, ZCASH_ERR_ENGINE);
    unsafe {
        assert!(!CStr::from_ptr(out).to_bytes().is_empty());
        zcash_string_free(out);
    }
    assert_eq!(rayon::current_num_threads(), 2);
}
