//! The foreign-function doorways onto [`crate::core`].
//!
//! Each doorway only checks pointers, decodes arguments and calls the shared
//! functions, so every platform answers identically.

pub(crate) mod c;
#[cfg(any(target_os = "android", feature = "jni-host-test"))]
pub(crate) mod jni;
