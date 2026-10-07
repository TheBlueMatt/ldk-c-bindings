// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Selective disclosure support for BOLT 12 payer proofs.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// Error during selective disclosure operations.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum SelectiveDisclosureError {
	/// The omitted markers are not in strict ascending order.
	InvalidOmittedMarkersOrder,
	/// The omitted markers contain an invalid marker (0 or signature type).
	InvalidOmittedMarker,
	/// The nonce_hashes count doesn't match included TLVs.
	LeafHashCountMismatch,
	/// Insufficient missing_hashes to reconstruct the tree.
	InsufficientMissingHashes,
}
use lightning::offers::selective_disclosure::SelectiveDisclosureError as SelectiveDisclosureErrorImport;
pub(crate) type nativeSelectiveDisclosureError = SelectiveDisclosureErrorImport;

impl SelectiveDisclosureError {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeSelectiveDisclosureError {
		match self {
			SelectiveDisclosureError::InvalidOmittedMarkersOrder => nativeSelectiveDisclosureError::InvalidOmittedMarkersOrder,
			SelectiveDisclosureError::InvalidOmittedMarker => nativeSelectiveDisclosureError::InvalidOmittedMarker,
			SelectiveDisclosureError::LeafHashCountMismatch => nativeSelectiveDisclosureError::LeafHashCountMismatch,
			SelectiveDisclosureError::InsufficientMissingHashes => nativeSelectiveDisclosureError::InsufficientMissingHashes,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeSelectiveDisclosureError {
		match self {
			SelectiveDisclosureError::InvalidOmittedMarkersOrder => nativeSelectiveDisclosureError::InvalidOmittedMarkersOrder,
			SelectiveDisclosureError::InvalidOmittedMarker => nativeSelectiveDisclosureError::InvalidOmittedMarker,
			SelectiveDisclosureError::LeafHashCountMismatch => nativeSelectiveDisclosureError::LeafHashCountMismatch,
			SelectiveDisclosureError::InsufficientMissingHashes => nativeSelectiveDisclosureError::InsufficientMissingHashes,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &SelectiveDisclosureErrorImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeSelectiveDisclosureError) };
		match native {
			nativeSelectiveDisclosureError::InvalidOmittedMarkersOrder => SelectiveDisclosureError::InvalidOmittedMarkersOrder,
			nativeSelectiveDisclosureError::InvalidOmittedMarker => SelectiveDisclosureError::InvalidOmittedMarker,
			nativeSelectiveDisclosureError::LeafHashCountMismatch => SelectiveDisclosureError::LeafHashCountMismatch,
			nativeSelectiveDisclosureError::InsufficientMissingHashes => SelectiveDisclosureError::InsufficientMissingHashes,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeSelectiveDisclosureError) -> Self {
		match native {
			nativeSelectiveDisclosureError::InvalidOmittedMarkersOrder => SelectiveDisclosureError::InvalidOmittedMarkersOrder,
			nativeSelectiveDisclosureError::InvalidOmittedMarker => SelectiveDisclosureError::InvalidOmittedMarker,
			nativeSelectiveDisclosureError::LeafHashCountMismatch => SelectiveDisclosureError::LeafHashCountMismatch,
			nativeSelectiveDisclosureError::InsufficientMissingHashes => SelectiveDisclosureError::InsufficientMissingHashes,
		}
	}
}
/// Creates a copy of the SelectiveDisclosureError
#[no_mangle]
pub extern "C" fn SelectiveDisclosureError_clone(orig: &SelectiveDisclosureError) -> SelectiveDisclosureError {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SelectiveDisclosureError_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const SelectiveDisclosureError)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SelectiveDisclosureError_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut SelectiveDisclosureError) };
}
#[no_mangle]
/// Utility method to constructs a new InvalidOmittedMarkersOrder-variant SelectiveDisclosureError
pub extern "C" fn SelectiveDisclosureError_invalid_omitted_markers_order() -> SelectiveDisclosureError {
	SelectiveDisclosureError::InvalidOmittedMarkersOrder}
#[no_mangle]
/// Utility method to constructs a new InvalidOmittedMarker-variant SelectiveDisclosureError
pub extern "C" fn SelectiveDisclosureError_invalid_omitted_marker() -> SelectiveDisclosureError {
	SelectiveDisclosureError::InvalidOmittedMarker}
#[no_mangle]
/// Utility method to constructs a new LeafHashCountMismatch-variant SelectiveDisclosureError
pub extern "C" fn SelectiveDisclosureError_leaf_hash_count_mismatch() -> SelectiveDisclosureError {
	SelectiveDisclosureError::LeafHashCountMismatch}
#[no_mangle]
/// Utility method to constructs a new InsufficientMissingHashes-variant SelectiveDisclosureError
pub extern "C" fn SelectiveDisclosureError_insufficient_missing_hashes() -> SelectiveDisclosureError {
	SelectiveDisclosureError::InsufficientMissingHashes}
/// Get a string which allows debug introspection of a SelectiveDisclosureError object
pub extern "C" fn SelectiveDisclosureError_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::selective_disclosure::SelectiveDisclosureError }).into()}
/// Checks if two SelectiveDisclosureErrors contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn SelectiveDisclosureError_eq(a: &SelectiveDisclosureError, b: &SelectiveDisclosureError) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
