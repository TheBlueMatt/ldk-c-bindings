// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-51 / LSPS1 server object, [`LSPS1ServiceHandler`].

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning_liquidity::lsps1::service::LSPS1ServiceConfig as nativeLSPS1ServiceConfigImport;
pub(crate) type nativeLSPS1ServiceConfig = nativeLSPS1ServiceConfigImport;

/// Server-side configuration options for bLIP-51 / LSPS1 channel requests.
#[must_use]
#[repr(C)]
pub struct LSPS1ServiceConfig {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPS1ServiceConfig,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPS1ServiceConfig {
	type Target = nativeLSPS1ServiceConfig;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPS1ServiceConfig { }
unsafe impl core::marker::Sync for LSPS1ServiceConfig { }
impl Drop for LSPS1ServiceConfig {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPS1ServiceConfig>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPS1ServiceConfig, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPS1ServiceConfig_free(this_obj: LSPS1ServiceConfig) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS1ServiceConfig_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPS1ServiceConfig) };
}
#[allow(unused)]
impl LSPS1ServiceConfig {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPS1ServiceConfig {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPS1ServiceConfig {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPS1ServiceConfig {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// The options supported by the LSP.
#[no_mangle]
pub extern "C" fn LSPS1ServiceConfig_get_supported_options(this_ptr: &LSPS1ServiceConfig) -> crate::lightning_liquidity::lsps1::msgs::LSPS1Options {
	let mut inner_val = &mut LSPS1ServiceConfig::get_native_mut_ref(this_ptr).supported_options;
	crate::lightning_liquidity::lsps1::msgs::LSPS1Options { inner: unsafe { ObjOps::nonnull_ptr_to_inner((inner_val as *const lightning_liquidity::lsps1::msgs::LSPS1Options<>) as *mut _) }, is_owned: false }
}
/// The options supported by the LSP.
#[no_mangle]
pub extern "C" fn LSPS1ServiceConfig_set_supported_options(this_ptr: &mut LSPS1ServiceConfig, mut val: crate::lightning_liquidity::lsps1::msgs::LSPS1Options) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.supported_options = *unsafe { Box::from_raw(val.take_inner()) };
}
/// Constructs a new LSPS1ServiceConfig given each field
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS1ServiceConfig_new(mut supported_options_arg: crate::lightning_liquidity::lsps1::msgs::LSPS1Options) -> LSPS1ServiceConfig {
	LSPS1ServiceConfig { inner: ObjOps::heap_alloc(nativeLSPS1ServiceConfig {
		supported_options: *unsafe { Box::from_raw(supported_options_arg.take_inner()) },
	}), is_owned: true }
}
impl Clone for LSPS1ServiceConfig {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLSPS1ServiceConfig>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS1ServiceConfig_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLSPS1ServiceConfig) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LSPS1ServiceConfig
pub extern "C" fn LSPS1ServiceConfig_clone(orig: &LSPS1ServiceConfig) -> LSPS1ServiceConfig {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a LSPS1ServiceConfig object
pub extern "C" fn LSPS1ServiceConfig_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig }).into()}
/// Indicates which payment method was used for the order.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum PaymentMethod {
	/// A Lightning payment using BOLT 11.
	Bolt11,
	/// A Lightning payment using BOLT 12.
	Bolt12,
	/// An onchain payment.
	Onchain,
}
use lightning_liquidity::lsps1::service::PaymentMethod as PaymentMethodImport;
pub(crate) type nativePaymentMethod = PaymentMethodImport;

impl PaymentMethod {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativePaymentMethod {
		match self {
			PaymentMethod::Bolt11 => nativePaymentMethod::Bolt11,
			PaymentMethod::Bolt12 => nativePaymentMethod::Bolt12,
			PaymentMethod::Onchain => nativePaymentMethod::Onchain,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativePaymentMethod {
		match self {
			PaymentMethod::Bolt11 => nativePaymentMethod::Bolt11,
			PaymentMethod::Bolt12 => nativePaymentMethod::Bolt12,
			PaymentMethod::Onchain => nativePaymentMethod::Onchain,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &PaymentMethodImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativePaymentMethod) };
		match native {
			nativePaymentMethod::Bolt11 => PaymentMethod::Bolt11,
			nativePaymentMethod::Bolt12 => PaymentMethod::Bolt12,
			nativePaymentMethod::Onchain => PaymentMethod::Onchain,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativePaymentMethod) -> Self {
		match native {
			nativePaymentMethod::Bolt11 => PaymentMethod::Bolt11,
			nativePaymentMethod::Bolt12 => PaymentMethod::Bolt12,
			nativePaymentMethod::Onchain => PaymentMethod::Onchain,
		}
	}
}
/// Creates a copy of the PaymentMethod
#[no_mangle]
pub extern "C" fn PaymentMethod_clone(orig: &PaymentMethod) -> PaymentMethod {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PaymentMethod_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const PaymentMethod)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PaymentMethod_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut PaymentMethod) };
}
#[no_mangle]
/// Utility method to constructs a new Bolt11-variant PaymentMethod
pub extern "C" fn PaymentMethod_bolt11() -> PaymentMethod {
	PaymentMethod::Bolt11}
#[no_mangle]
/// Utility method to constructs a new Bolt12-variant PaymentMethod
pub extern "C" fn PaymentMethod_bolt12() -> PaymentMethod {
	PaymentMethod::Bolt12}
#[no_mangle]
/// Utility method to constructs a new Onchain-variant PaymentMethod
pub extern "C" fn PaymentMethod_onchain() -> PaymentMethod {
	PaymentMethod::Onchain}
/// Get a string which allows debug introspection of a PaymentMethod object
pub extern "C" fn PaymentMethod_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps1::service::PaymentMethod }).into()}
/// Checks if two PaymentMethods contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn PaymentMethod_eq(a: &PaymentMethod, b: &PaymentMethod) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
