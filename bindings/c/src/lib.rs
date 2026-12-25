//! The C API of charon and the engine host under it.
//!
//! [`host`] runs an engine on a thread of its own and takes requests from any thread.
//! [`ffi`] puts the C functions of `include/charon.h` over it.

extern crate alloc;

mod fallible;
pub mod ffi;
pub mod host;
