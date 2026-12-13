// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-52 / LSPS2 client object, [`LSPS2ClientHandler`].

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning_liquidity::lsps2::client::LSPS2ClientConfig as nativeLSPS2ClientConfigImport;
pub(crate) type nativeLSPS2ClientConfig = nativeLSPS2ClientConfigImport;

/// Client-side configuration options for JIT channels.
#[must_use]
#[repr(C)]
pub struct LSPS2ClientConfig {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPS2ClientConfig,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPS2ClientConfig {
	type Target = nativeLSPS2ClientConfig;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPS2ClientConfig { }
unsafe impl core::marker::Sync for LSPS2ClientConfig { }
impl Drop for LSPS2ClientConfig {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPS2ClientConfig>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPS2ClientConfig, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPS2ClientConfig_free(this_obj: LSPS2ClientConfig) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS2ClientConfig_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPS2ClientConfig) };
}
#[allow(unused)]
impl LSPS2ClientConfig {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPS2ClientConfig {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPS2ClientConfig {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPS2ClientConfig {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Constructs a new LSPS2ClientConfig given each field
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS2ClientConfig_new() -> LSPS2ClientConfig {
	LSPS2ClientConfig { inner: ObjOps::heap_alloc(nativeLSPS2ClientConfig {
	}), is_owned: true }
}
impl Clone for LSPS2ClientConfig {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLSPS2ClientConfig>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS2ClientConfig_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLSPS2ClientConfig) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LSPS2ClientConfig
pub extern "C" fn LSPS2ClientConfig_clone(orig: &LSPS2ClientConfig) -> LSPS2ClientConfig {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a LSPS2ClientConfig object
pub extern "C" fn LSPS2ClientConfig_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig }).into()}
