// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-52 / LSPS2 server-side object, [`LSPS2ServiceHandler`].

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning_liquidity::lsps2::service::LSPS2ServiceConfig as nativeLSPS2ServiceConfigImport;
pub(crate) type nativeLSPS2ServiceConfig = nativeLSPS2ServiceConfigImport;

/// Server-side configuration options for JIT channels.
#[must_use]
#[repr(C)]
pub struct LSPS2ServiceConfig {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPS2ServiceConfig,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPS2ServiceConfig {
	type Target = nativeLSPS2ServiceConfig;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPS2ServiceConfig { }
unsafe impl core::marker::Sync for LSPS2ServiceConfig { }
impl Drop for LSPS2ServiceConfig {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPS2ServiceConfig>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPS2ServiceConfig, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPS2ServiceConfig_free(this_obj: LSPS2ServiceConfig) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS2ServiceConfig_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPS2ServiceConfig) };
}
#[allow(unused)]
impl LSPS2ServiceConfig {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPS2ServiceConfig {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPS2ServiceConfig {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPS2ServiceConfig {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Used to calculate the promise for channel parameters supplied to clients.
///
/// Note: If this changes then old promises given out will be considered invalid.
#[no_mangle]
pub extern "C" fn LSPS2ServiceConfig_get_promise_secret(this_ptr: &LSPS2ServiceConfig) -> *const [u8; 32] {
	let mut inner_val = &mut LSPS2ServiceConfig::get_native_mut_ref(this_ptr).promise_secret;
	inner_val
}
/// Used to calculate the promise for channel parameters supplied to clients.
///
/// Note: If this changes then old promises given out will be considered invalid.
#[no_mangle]
pub extern "C" fn LSPS2ServiceConfig_set_promise_secret(this_ptr: &mut LSPS2ServiceConfig, mut val: crate::c_types::ThirtyTwoBytes) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.promise_secret = val.data;
}
/// Constructs a new LSPS2ServiceConfig given each field
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS2ServiceConfig_new(mut promise_secret_arg: crate::c_types::ThirtyTwoBytes) -> LSPS2ServiceConfig {
	LSPS2ServiceConfig { inner: ObjOps::heap_alloc(nativeLSPS2ServiceConfig {
		promise_secret: promise_secret_arg.data,
	}), is_owned: true }
}
impl Clone for LSPS2ServiceConfig {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLSPS2ServiceConfig>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS2ServiceConfig_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLSPS2ServiceConfig) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LSPS2ServiceConfig
pub extern "C" fn LSPS2ServiceConfig_clone(orig: &LSPS2ServiceConfig) -> LSPS2ServiceConfig {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a LSPS2ServiceConfig object
pub extern "C" fn LSPS2ServiceConfig_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig }).into()}
