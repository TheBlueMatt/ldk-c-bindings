// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! LSPS5 Validator

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// Maximum number of recent signatures to track for replay attack prevention.

#[no_mangle]
pub static MAX_RECENT_SIGNATURES: usize = lightning_liquidity::lsps5::validator::MAX_RECENT_SIGNATURES;

use lightning_liquidity::lsps5::validator::LSPS5Validator as nativeLSPS5ValidatorImport;
pub(crate) type nativeLSPS5Validator = nativeLSPS5ValidatorImport;

/// A utility for validating webhook notifications from an LSP.
///
/// In a typical setup, a proxy server receives webhook notifications from the LSP
/// and then forwards them to the client (e.g., via mobile push notifications).
/// This validator should be used by the proxy to verify the authenticity and
/// integrity of the notification before processing or forwarding it.
///
/// # Core Capabilities
///
///  - `validate(...)` -> Verifies signature, and protects against replay attacks.
///
/// The validator stores a [`small number`] of the most recently seen signatures
/// to protect against replays of the same notification.
///
/// [`small number`]: MAX_RECENT_SIGNATURES
/// [`bLIP-55 / LSPS5 specification`]: https://github.com/lightning/blips/pull/55/files
#[must_use]
#[repr(C)]
pub struct LSPS5Validator {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPS5Validator,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPS5Validator {
	type Target = nativeLSPS5Validator;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPS5Validator { }
unsafe impl core::marker::Sync for LSPS5Validator { }
impl Drop for LSPS5Validator {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPS5Validator>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPS5Validator, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPS5Validator_free(this_obj: LSPS5Validator) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Validator_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPS5Validator) };
}
#[allow(unused)]
impl LSPS5Validator {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPS5Validator {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPS5Validator {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPS5Validator {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Create a new LSPS5Validator instance.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5Validator_new() -> crate::lightning_liquidity::lsps5::validator::LSPS5Validator {
	let mut ret = lightning_liquidity::lsps5::validator::LSPS5Validator::new();
	crate::lightning_liquidity::lsps5::validator::LSPS5Validator { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Parse and validate a webhook notification received from an LSP.
///
/// Verifies the webhook delivery by verifying the zbase32 LN-style signature against the LSP's node ID and ensuring that the signature is not a replay of a previously seen notification (within the last [`MAX_RECENT_SIGNATURES`] notifications).
///
/// Call this method on your proxy/server before processing any webhook notification
/// to ensure its authenticity.
///
/// # Parameters
/// - `counterparty_node_id`: The LSP's public key, used to verify the signature.
/// - `timestamp`: ISO8601 time when the LSP created the notification.
/// - `signature`: The zbase32-encoded LN signature over timestamp+body.
/// - `notification`: The [`WebhookNotification`] received from the LSP.
///
/// Returns the validated [`WebhookNotification`] or an error for signature verification failure or replay attack.
///
/// [`WebhookNotification`]: super::msgs::WebhookNotification
/// [`MAX_RECENT_SIGNATURES`]: MAX_RECENT_SIGNATURES
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5Validator_validate(this_arg: &crate::lightning_liquidity::lsps5::validator::LSPS5Validator, mut counterparty_node_id: crate::c_types::PublicKey, timestamp: &crate::lightning_liquidity::lsps0::ser::LSPSDateTime, mut signature: crate::c_types::Str, notification: &crate::lightning_liquidity::lsps5::msgs::WebhookNotification) -> crate::c_types::derived::CResult_WebhookNotificationLSPS5ClientErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.validate(counterparty_node_id.into_rust(), timestamp.get_native_ref(), signature.into_str(), notification.get_native_ref());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError::native_into(e) }).into() };
	local_ret
}

