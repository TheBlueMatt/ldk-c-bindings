// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Service implementation for LSPS5 webhook registration.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning_liquidity::lsps5::service::LSPS5ServiceConfig as nativeLSPS5ServiceConfigImport;
pub(crate) type nativeLSPS5ServiceConfig = nativeLSPS5ServiceConfigImport;

/// Server-side configuration options for LSPS5 Webhook Registration.
#[must_use]
#[repr(C)]
pub struct LSPS5ServiceConfig {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPS5ServiceConfig,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPS5ServiceConfig {
	type Target = nativeLSPS5ServiceConfig;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPS5ServiceConfig { }
unsafe impl core::marker::Sync for LSPS5ServiceConfig { }
impl Drop for LSPS5ServiceConfig {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPS5ServiceConfig>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPS5ServiceConfig, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPS5ServiceConfig_free(this_obj: LSPS5ServiceConfig) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ServiceConfig_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPS5ServiceConfig) };
}
#[allow(unused)]
impl LSPS5ServiceConfig {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPS5ServiceConfig {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPS5ServiceConfig {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPS5ServiceConfig {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Maximum number of webhooks allowed per client.
#[no_mangle]
pub extern "C" fn LSPS5ServiceConfig_get_max_webhooks_per_client(this_ptr: &LSPS5ServiceConfig) -> u32 {
	let mut inner_val = &mut LSPS5ServiceConfig::get_native_mut_ref(this_ptr).max_webhooks_per_client;
	*inner_val
}
/// Maximum number of webhooks allowed per client.
#[no_mangle]
pub extern "C" fn LSPS5ServiceConfig_set_max_webhooks_per_client(this_ptr: &mut LSPS5ServiceConfig, mut val: u32) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.max_webhooks_per_client = val;
}
/// Constructs a new LSPS5ServiceConfig given each field
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5ServiceConfig_new(mut max_webhooks_per_client_arg: u32) -> LSPS5ServiceConfig {
	LSPS5ServiceConfig { inner: ObjOps::heap_alloc(nativeLSPS5ServiceConfig {
		max_webhooks_per_client: max_webhooks_per_client_arg,
	}), is_owned: true }
}
impl Clone for LSPS5ServiceConfig {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLSPS5ServiceConfig>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ServiceConfig_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLSPS5ServiceConfig) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LSPS5ServiceConfig
pub extern "C" fn LSPS5ServiceConfig_clone(orig: &LSPS5ServiceConfig) -> LSPS5ServiceConfig {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a LSPS5ServiceConfig object
pub extern "C" fn LSPS5ServiceConfig_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig }).into()}
/// Default maximum number of webhooks allowed per client.

#[no_mangle]
pub static DEFAULT_MAX_WEBHOOKS_PER_CLIENT: u32 = lightning_liquidity::lsps5::service::DEFAULT_MAX_WEBHOOKS_PER_CLIENT;
/// Creates a "default" LSPS5ServiceConfig. See struct and individual field documentaiton for details on which values are used.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5ServiceConfig_default() -> LSPS5ServiceConfig {
	LSPS5ServiceConfig { inner: ObjOps::heap_alloc(Default::default()), is_owned: true }
}
