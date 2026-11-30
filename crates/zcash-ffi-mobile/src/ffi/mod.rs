//! The foreign-function doorways onto [`crate::core`].
//!
//! Each doorway only checks pointers, decodes arguments and calls the shared
//! functions, so every platform answers identically.

pub(crate) mod c;
// The Android JNI module will be declared here by the follow-up change.
