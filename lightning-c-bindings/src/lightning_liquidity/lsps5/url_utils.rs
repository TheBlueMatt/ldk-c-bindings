// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! URL utilities for LSPS5 webhook notifications.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning_liquidity::lsps5::url_utils::LSPSUrl as nativeLSPSUrlImport;
pub(crate) type nativeLSPSUrl = nativeLSPSUrlImport;

/// Represents a parsed URL for LSPS5 webhook notifications.
#[must_use]
#[repr(C)]
pub struct LSPSUrl {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPSUrl,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPSUrl {
	type Target = nativeLSPSUrl;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPSUrl { }
unsafe impl core::marker::Sync for LSPSUrl { }
impl Drop for LSPSUrl {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPSUrl>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPSUrl, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPSUrl_free(this_obj: LSPSUrl) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPSUrl_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPSUrl) };
}
#[allow(unused)]
impl LSPSUrl {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPSUrl {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPSUrl {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPSUrl {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a LSPSUrl object
pub extern "C" fn LSPSUrl_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::url_utils::LSPSUrl }).into()}
impl Clone for LSPSUrl {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLSPSUrl>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPSUrl_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLSPSUrl) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LSPSUrl
pub extern "C" fn LSPSUrl_clone(orig: &LSPSUrl) -> LSPSUrl {
	Clone::clone(orig)
}
/// Checks if two LSPSUrls contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn LSPSUrl_eq(a: &LSPSUrl, b: &LSPSUrl) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// Generates a non-cryptographic 64-bit hash of the LSPSUrl.
#[no_mangle]
pub extern "C" fn LSPSUrl_hash(o: &LSPSUrl) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Parses a URL string into a URL instance.
///
/// # Arguments
/// * `url_str` - The URL string to parse
///
/// # Returns
/// A Result containing either the parsed URL or an error message.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPSUrl_parse(mut url_str: crate::c_types::Str) -> crate::c_types::derived::CResult_LSPSUrlLSPS5ProtocolErrorZ {
	let mut ret = lightning_liquidity::lsps5::url_utils::LSPSUrl::parse(url_str.into_string());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::url_utils::LSPSUrl { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::native_into(e) }).into() };
	local_ret
}

/// Returns URL length in bytes.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPSUrl_url_length(this_arg: &crate::lightning_liquidity::lsps5::url_utils::LSPSUrl) -> usize {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.url_length();
	ret
}

/// Returns the full URL string.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPSUrl_url(this_arg: &crate::lightning_liquidity::lsps5::url_utils::LSPSUrl) -> crate::c_types::Str {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.url();
	ret.into()
}

#[no_mangle]
/// Serialize the LSPSUrl object into a byte array which can be read by LSPSUrl_read
pub extern "C" fn LSPSUrl_write(obj: &crate::lightning_liquidity::lsps5::url_utils::LSPSUrl) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn LSPSUrl_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning_liquidity::lsps5::url_utils::nativeLSPSUrl) })
}
#[no_mangle]
/// Read a LSPSUrl from a byte array, created by LSPSUrl_write
pub extern "C" fn LSPSUrl_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_LSPSUrlDecodeErrorZ {
	let res: Result<lightning_liquidity::lsps5::url_utils::LSPSUrl, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::url_utils::LSPSUrl { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
