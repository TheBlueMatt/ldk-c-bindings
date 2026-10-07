// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module provides synchronous wrappers around [`BumpTransactionEventHandler`] and related types.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync as nativeBumpTransactionEventHandlerSyncImport;
pub(crate) type nativeBumpTransactionEventHandlerSync = nativeBumpTransactionEventHandlerSyncImport<crate::lightning::chain::chaininterface::BroadcasterInterface, crate::lightning::util::wallet_utils::CoinSelectionSourceSync, crate::lightning::sign::SignerProvider, crate::lightning::util::logger::Logger, >;

/// A handler for [`Event::BumpTransaction`] events that sources confirmed UTXOs from a
/// [`CoinSelectionSourceSync`] to fee bump transactions via Child-Pays-For-Parent (CPFP) or
/// Replace-By-Fee (RBF).
///
/// For an asynchronous version of this handler, see [`BumpTransactionEventHandler`].
///
/// [`Event::BumpTransaction`]: crate::events::Event::BumpTransaction
#[must_use]
#[repr(C)]
pub struct BumpTransactionEventHandlerSync {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeBumpTransactionEventHandlerSync,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for BumpTransactionEventHandlerSync {
	type Target = nativeBumpTransactionEventHandlerSync;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for BumpTransactionEventHandlerSync { }
unsafe impl core::marker::Sync for BumpTransactionEventHandlerSync { }
impl Drop for BumpTransactionEventHandlerSync {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeBumpTransactionEventHandlerSync>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the BumpTransactionEventHandlerSync, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn BumpTransactionEventHandlerSync_free(this_obj: BumpTransactionEventHandlerSync) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn BumpTransactionEventHandlerSync_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeBumpTransactionEventHandlerSync) };
}
#[allow(unused)]
impl BumpTransactionEventHandlerSync {
	pub(crate) fn get_native_ref(&self) -> &'static nativeBumpTransactionEventHandlerSync {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeBumpTransactionEventHandlerSync {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeBumpTransactionEventHandlerSync {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Constructs a new instance of [`BumpTransactionEventHandlerSync`].
#[must_use]
#[no_mangle]
pub extern "C" fn BumpTransactionEventHandlerSync_new(mut broadcaster: crate::lightning::chain::chaininterface::BroadcasterInterface, mut utxo_source: crate::lightning::util::wallet_utils::CoinSelectionSourceSync, mut signer_provider: crate::lightning::sign::SignerProvider, mut logger: crate::lightning::util::logger::Logger) -> crate::lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync {
	let mut ret = lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync::new(broadcaster, utxo_source, signer_provider, logger);
	crate::lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Handles all variants of [`BumpTransactionEvent`].
#[no_mangle]
pub extern "C" fn BumpTransactionEventHandlerSync_handle_event(this_arg: &crate::lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync, event: &crate::lightning::events::bump_transaction::BumpTransactionEvent) {
	unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.handle_event(&event.to_native())
}

