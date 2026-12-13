// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Payer proofs for BOLT 12 invoices.
//!
//! A [`PayerProof`] cryptographically proves that a BOLT 12 invoice was paid by demonstrating:
//! - Possession of the payment preimage (proving the payment occurred)
//! - A valid invoice signature over a merkle root (proving the invoice is authentic)
//! - The payer's signature (proving who authorized the payment)
//!
//! This implements the payer proof extension to BOLT 12 as specified in
//! <https://github.com/lightning/bolts/pull/1295>.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// The BOLT 12 invoice that was paid.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum PaidBolt12Invoice {
	/// A standard BOLT 12 invoice, allowing proof of payment.
	///
	/// The payer signing key needed to build a payer proof is re-derived from the invoice's own
	/// payer metadata, so no separate [`Nonce`] needs to be stored alongside it.
	///
	/// [`Nonce`]: crate::offers::nonce::Nonce
	Bolt12Invoice(
		crate::lightning::offers::invoice::Bolt12Invoice),
	/// A static invoice used in async payments, where proof of payment is not possible.
	StaticInvoice(
		crate::lightning::offers::static_invoice::StaticInvoice),
}
use lightning::offers::payer_proof::PaidBolt12Invoice as PaidBolt12InvoiceImport;
pub(crate) type nativePaidBolt12Invoice = PaidBolt12InvoiceImport;

impl PaidBolt12Invoice {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativePaidBolt12Invoice {
		match self {
			PaidBolt12Invoice::Bolt12Invoice (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativePaidBolt12Invoice::Bolt12Invoice (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
			PaidBolt12Invoice::StaticInvoice (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativePaidBolt12Invoice::StaticInvoice (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativePaidBolt12Invoice {
		match self {
			PaidBolt12Invoice::Bolt12Invoice (mut a, ) => {
				nativePaidBolt12Invoice::Bolt12Invoice (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
			PaidBolt12Invoice::StaticInvoice (mut a, ) => {
				nativePaidBolt12Invoice::StaticInvoice (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &PaidBolt12InvoiceImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativePaidBolt12Invoice) };
		match native {
			nativePaidBolt12Invoice::Bolt12Invoice (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				PaidBolt12Invoice::Bolt12Invoice (
					crate::lightning::offers::invoice::Bolt12Invoice { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
			nativePaidBolt12Invoice::StaticInvoice (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				PaidBolt12Invoice::StaticInvoice (
					crate::lightning::offers::static_invoice::StaticInvoice { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativePaidBolt12Invoice) -> Self {
		match native {
			nativePaidBolt12Invoice::Bolt12Invoice (mut a, ) => {
				PaidBolt12Invoice::Bolt12Invoice (
					crate::lightning::offers::invoice::Bolt12Invoice { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
			nativePaidBolt12Invoice::StaticInvoice (mut a, ) => {
				PaidBolt12Invoice::StaticInvoice (
					crate::lightning::offers::static_invoice::StaticInvoice { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
		}
	}
}
/// Frees any resources used by the PaidBolt12Invoice
#[no_mangle]
pub extern "C" fn PaidBolt12Invoice_free(this_ptr: PaidBolt12Invoice) { }
/// Creates a copy of the PaidBolt12Invoice
#[no_mangle]
pub extern "C" fn PaidBolt12Invoice_clone(orig: &PaidBolt12Invoice) -> PaidBolt12Invoice {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PaidBolt12Invoice_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const PaidBolt12Invoice)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PaidBolt12Invoice_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut PaidBolt12Invoice) };
}
#[no_mangle]
/// Utility method to constructs a new Bolt12Invoice-variant PaidBolt12Invoice
pub extern "C" fn PaidBolt12Invoice_bolt12_invoice(a: crate::lightning::offers::invoice::Bolt12Invoice) -> PaidBolt12Invoice {
	PaidBolt12Invoice::Bolt12Invoice(a, )
}
#[no_mangle]
/// Utility method to constructs a new StaticInvoice-variant PaidBolt12Invoice
pub extern "C" fn PaidBolt12Invoice_static_invoice(a: crate::lightning::offers::static_invoice::StaticInvoice) -> PaidBolt12Invoice {
	PaidBolt12Invoice::StaticInvoice(a, )
}
/// Get a string which allows debug introspection of a PaidBolt12Invoice object
pub extern "C" fn PaidBolt12Invoice_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::payer_proof::PaidBolt12Invoice }).into()}
/// Checks if two PaidBolt12Invoices contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn PaidBolt12Invoice_eq(a: &PaidBolt12Invoice, b: &PaidBolt12Invoice) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
/// Generates a non-cryptographic 64-bit hash of the PaidBolt12Invoice.
#[no_mangle]
pub extern "C" fn PaidBolt12Invoice_hash(o: &PaidBolt12Invoice) -> u64 {
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(&o.to_native(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
#[no_mangle]
/// Serialize the PaidBolt12Invoice object into a byte array which can be read by PaidBolt12Invoice_read
pub extern "C" fn PaidBolt12Invoice_write(obj: &crate::lightning::offers::payer_proof::PaidBolt12Invoice) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(&unsafe { &*obj }.to_native())
}
#[allow(unused)]
pub(crate) extern "C" fn PaidBolt12Invoice_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	PaidBolt12Invoice_write(unsafe { &*(obj as *const PaidBolt12Invoice) })
}
#[no_mangle]
/// Read a PaidBolt12Invoice from a byte array, created by PaidBolt12Invoice_write
pub extern "C" fn PaidBolt12Invoice_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_PaidBolt12InvoiceDecodeErrorZ {
	let res: Result<lightning::offers::payer_proof::PaidBolt12Invoice, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::payer_proof::PaidBolt12Invoice::native_into(o) }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// Error when building or verifying a payer proof.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum PayerProofError {
	/// The invoice is not a [`Bolt12Invoice`] (e.g., it is a [`StaticInvoice`]).
	///
	/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
	IncompatibleInvoice,
	/// The preimage doesn't match the invoice's payment hash.
	PreimageMismatch,
	/// Error during merkle tree operations.
	MerkleError(
		crate::lightning::offers::selective_disclosure::SelectiveDisclosureError),
	/// The invoice signature is invalid.
	InvalidInvoiceSignature,
	/// Failed to re-derive the payer signing key from the invoice's payer metadata.
	KeyDerivationFailed,
	/// The given TLV type cannot be included in a payer proof. Carries the offending
	/// type number. Reasons include `PAYER_METADATA_TYPE`, TLVs in `SIGNATURE_TYPES`,
	/// or TLVs in `PAYER_PROOF_DATA_TYPES`.
	DisallowedTlvType(
		u64),
	/// Error decoding the payer proof.
	DecodeError(
		crate::lightning::ln::msgs::DecodeError),
}
use lightning::offers::payer_proof::PayerProofError as PayerProofErrorImport;
pub(crate) type nativePayerProofError = PayerProofErrorImport;

impl PayerProofError {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativePayerProofError {
		match self {
			PayerProofError::IncompatibleInvoice => nativePayerProofError::IncompatibleInvoice,
			PayerProofError::PreimageMismatch => nativePayerProofError::PreimageMismatch,
			PayerProofError::MerkleError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativePayerProofError::MerkleError (
					a_nonref.into_native(),
				)
			},
			PayerProofError::InvalidInvoiceSignature => nativePayerProofError::InvalidInvoiceSignature,
			PayerProofError::KeyDerivationFailed => nativePayerProofError::KeyDerivationFailed,
			PayerProofError::DisallowedTlvType (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativePayerProofError::DisallowedTlvType (
					a_nonref,
				)
			},
			PayerProofError::DecodeError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativePayerProofError::DecodeError (
					a_nonref.into_native(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativePayerProofError {
		match self {
			PayerProofError::IncompatibleInvoice => nativePayerProofError::IncompatibleInvoice,
			PayerProofError::PreimageMismatch => nativePayerProofError::PreimageMismatch,
			PayerProofError::MerkleError (mut a, ) => {
				nativePayerProofError::MerkleError (
					a.into_native(),
				)
			},
			PayerProofError::InvalidInvoiceSignature => nativePayerProofError::InvalidInvoiceSignature,
			PayerProofError::KeyDerivationFailed => nativePayerProofError::KeyDerivationFailed,
			PayerProofError::DisallowedTlvType (mut a, ) => {
				nativePayerProofError::DisallowedTlvType (
					a,
				)
			},
			PayerProofError::DecodeError (mut a, ) => {
				nativePayerProofError::DecodeError (
					a.into_native(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &PayerProofErrorImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativePayerProofError) };
		match native {
			nativePayerProofError::IncompatibleInvoice => PayerProofError::IncompatibleInvoice,
			nativePayerProofError::PreimageMismatch => PayerProofError::PreimageMismatch,
			nativePayerProofError::MerkleError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				PayerProofError::MerkleError (
					crate::lightning::offers::selective_disclosure::SelectiveDisclosureError::native_into(a_nonref),
				)
			},
			nativePayerProofError::InvalidInvoiceSignature => PayerProofError::InvalidInvoiceSignature,
			nativePayerProofError::KeyDerivationFailed => PayerProofError::KeyDerivationFailed,
			nativePayerProofError::DisallowedTlvType (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				PayerProofError::DisallowedTlvType (
					a_nonref,
				)
			},
			nativePayerProofError::DecodeError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				PayerProofError::DecodeError (
					crate::lightning::ln::msgs::DecodeError::native_into(a_nonref),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativePayerProofError) -> Self {
		match native {
			nativePayerProofError::IncompatibleInvoice => PayerProofError::IncompatibleInvoice,
			nativePayerProofError::PreimageMismatch => PayerProofError::PreimageMismatch,
			nativePayerProofError::MerkleError (mut a, ) => {
				PayerProofError::MerkleError (
					crate::lightning::offers::selective_disclosure::SelectiveDisclosureError::native_into(a),
				)
			},
			nativePayerProofError::InvalidInvoiceSignature => PayerProofError::InvalidInvoiceSignature,
			nativePayerProofError::KeyDerivationFailed => PayerProofError::KeyDerivationFailed,
			nativePayerProofError::DisallowedTlvType (mut a, ) => {
				PayerProofError::DisallowedTlvType (
					a,
				)
			},
			nativePayerProofError::DecodeError (mut a, ) => {
				PayerProofError::DecodeError (
					crate::lightning::ln::msgs::DecodeError::native_into(a),
				)
			},
		}
	}
}
/// Frees any resources used by the PayerProofError
#[no_mangle]
pub extern "C" fn PayerProofError_free(this_ptr: PayerProofError) { }
/// Creates a copy of the PayerProofError
#[no_mangle]
pub extern "C" fn PayerProofError_clone(orig: &PayerProofError) -> PayerProofError {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PayerProofError_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const PayerProofError)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PayerProofError_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut PayerProofError) };
}
#[no_mangle]
/// Utility method to constructs a new IncompatibleInvoice-variant PayerProofError
pub extern "C" fn PayerProofError_incompatible_invoice() -> PayerProofError {
	PayerProofError::IncompatibleInvoice}
#[no_mangle]
/// Utility method to constructs a new PreimageMismatch-variant PayerProofError
pub extern "C" fn PayerProofError_preimage_mismatch() -> PayerProofError {
	PayerProofError::PreimageMismatch}
#[no_mangle]
/// Utility method to constructs a new MerkleError-variant PayerProofError
pub extern "C" fn PayerProofError_merkle_error(a: crate::lightning::offers::selective_disclosure::SelectiveDisclosureError) -> PayerProofError {
	PayerProofError::MerkleError(a, )
}
#[no_mangle]
/// Utility method to constructs a new InvalidInvoiceSignature-variant PayerProofError
pub extern "C" fn PayerProofError_invalid_invoice_signature() -> PayerProofError {
	PayerProofError::InvalidInvoiceSignature}
#[no_mangle]
/// Utility method to constructs a new KeyDerivationFailed-variant PayerProofError
pub extern "C" fn PayerProofError_key_derivation_failed() -> PayerProofError {
	PayerProofError::KeyDerivationFailed}
#[no_mangle]
/// Utility method to constructs a new DisallowedTlvType-variant PayerProofError
pub extern "C" fn PayerProofError_disallowed_tlv_type(a: u64) -> PayerProofError {
	PayerProofError::DisallowedTlvType(a, )
}
#[no_mangle]
/// Utility method to constructs a new DecodeError-variant PayerProofError
pub extern "C" fn PayerProofError_decode_error(a: crate::lightning::ln::msgs::DecodeError) -> PayerProofError {
	PayerProofError::DecodeError(a, )
}
/// Get a string which allows debug introspection of a PayerProofError object
pub extern "C" fn PayerProofError_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::payer_proof::PayerProofError }).into()}
/// Checks if two PayerProofErrors contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn PayerProofError_eq(a: &PayerProofError, b: &PayerProofError) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
#[no_mangle]
/// Build a PayerProofError from a SelectiveDisclosureError
pub extern "C" fn PayerProofError_from_SelectiveDisclosureError(f: crate::lightning::offers::selective_disclosure::SelectiveDisclosureError) -> crate::lightning::offers::payer_proof::PayerProofError {
	let from_obj = f.into_native();
	crate::lightning::offers::payer_proof::PayerProofError::native_into((lightning::offers::payer_proof::PayerProofError::from(from_obj)))
}
#[no_mangle]
/// Build a PayerProofError from a DecodeError
pub extern "C" fn PayerProofError_from_DecodeError(f: crate::lightning::ln::msgs::DecodeError) -> crate::lightning::offers::payer_proof::PayerProofError {
	let from_obj = f.into_native();
	crate::lightning::offers::payer_proof::PayerProofError::native_into((lightning::offers::payer_proof::PayerProofError::from(from_obj)))
}

use lightning::offers::payer_proof::PayerProof as nativePayerProofImport;
pub(crate) type nativePayerProof = nativePayerProofImport;

/// A cryptographic proof that a BOLT 12 invoice was paid.
///
/// Contains the payment preimage, selective disclosure of invoice fields,
/// the invoice signature, and a payer signature proving who paid.
#[must_use]
#[repr(C)]
pub struct PayerProof {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativePayerProof,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for PayerProof {
	type Target = nativePayerProof;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for PayerProof { }
unsafe impl core::marker::Sync for PayerProof { }
impl Drop for PayerProof {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativePayerProof>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the PayerProof, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn PayerProof_free(this_obj: PayerProof) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PayerProof_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativePayerProof) };
}
#[allow(unused)]
impl PayerProof {
	pub(crate) fn get_native_ref(&self) -> &'static nativePayerProof {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativePayerProof {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativePayerProof {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for PayerProof {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativePayerProof>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn PayerProof_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativePayerProof) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the PayerProof
pub extern "C" fn PayerProof_clone(orig: &PayerProof) -> PayerProof {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a PayerProof object
pub extern "C" fn PayerProof_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::payer_proof::PayerProof }).into()}

use lightning::offers::payer_proof::UnsignedPayerProof as nativeUnsignedPayerProofImport;
pub(crate) type nativeUnsignedPayerProof = nativeUnsignedPayerProofImport;

/// An unsigned [`PayerProof`] ready for signing.
///
/// The serialised proof is stored as two byte buffers split at the
/// `proof_signature` TLV insertion point. [`Self::sign`] writes the freshly
/// computed `proof_signature` TLV between them to produce the final
/// [`PayerProof`] bytes, so no second serialisation pass is needed. The
/// [`TaggedHash`] is computed up front over the same concatenated stream.
#[must_use]
#[repr(C)]
pub struct UnsignedPayerProof {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeUnsignedPayerProof,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for UnsignedPayerProof {
	type Target = nativeUnsignedPayerProof;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for UnsignedPayerProof { }
unsafe impl core::marker::Sync for UnsignedPayerProof { }
impl Drop for UnsignedPayerProof {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeUnsignedPayerProof>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the UnsignedPayerProof, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn UnsignedPayerProof_free(this_obj: UnsignedPayerProof) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn UnsignedPayerProof_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeUnsignedPayerProof) };
}
#[allow(unused)]
impl UnsignedPayerProof {
	pub(crate) fn get_native_ref(&self) -> &'static nativeUnsignedPayerProof {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeUnsignedPayerProof {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeUnsignedPayerProof {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for UnsignedPayerProof {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeUnsignedPayerProof>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn UnsignedPayerProof_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeUnsignedPayerProof) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the UnsignedPayerProof
pub extern "C" fn UnsignedPayerProof_clone(orig: &UnsignedPayerProof) -> UnsignedPayerProof {
	Clone::clone(orig)
}
/// Signs the [`UnsignedPayerProof`] using the given function.
#[must_use]
#[no_mangle]
pub extern "C" fn UnsignedPayerProof_sign(this_arg: &crate::lightning::offers::payer_proof::UnsignedPayerProof, mut sign: crate::lightning::offers::payer_proof::SignPayerProofFn) -> crate::c_types::derived::CResult_PayerProofSignErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().sign(sign);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::payer_proof::PayerProof { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::offers::merkle::SignError::native_into(e) }).into() };
	local_ret
}

/// A function for signing an [`UnsignedPayerProof`].
#[repr(C)]
pub struct SignPayerProofFn {
	/// An opaque pointer which is passed to your function implementations as an argument.
	/// This has no meaning in the LDK, and can be NULL or any other value.
	pub this_arg: *mut c_void,
	/// Signs a [`TaggedHash`] computed over the payer-proof TLV stream, excluding
	/// the `proof_signature` TLV being produced.
	pub sign_payer_proof: extern "C" fn (this_arg: *const c_void, message: &crate::lightning::offers::payer_proof::UnsignedPayerProof) -> crate::c_types::derived::CResult_SchnorrSignatureNoneZ,
	/// Frees any resources associated with this object given its this_arg pointer.
	/// Does not need to free the outer struct containing function pointers and may be NULL is no resources need to be freed.
	pub free: Option<extern "C" fn(this_arg: *mut c_void)>,
}
unsafe impl Send for SignPayerProofFn {}
unsafe impl Sync for SignPayerProofFn {}
#[allow(unused)]
pub(crate) fn SignPayerProofFn_clone_fields(orig: &SignPayerProofFn) -> SignPayerProofFn {
	SignPayerProofFn {
		this_arg: orig.this_arg,
		sign_payer_proof: Clone::clone(&orig.sign_payer_proof),
		free: Clone::clone(&orig.free),
	}
}

use lightning::offers::payer_proof::SignPayerProofFn as rustSignPayerProofFn;
impl rustSignPayerProofFn for SignPayerProofFn {
	fn sign_payer_proof(&self, mut message: &lightning::offers::payer_proof::UnsignedPayerProof) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = (self.sign_payer_proof)(self.this_arg, &crate::lightning::offers::payer_proof::UnsignedPayerProof { inner: unsafe { ObjOps::nonnull_ptr_to_inner((message as *const lightning::offers::payer_proof::UnsignedPayerProof<>) as *mut _) }, is_owned: false });
		let mut local_ret = match ret.result_ok { true => Ok( { (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_rust() }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
}

pub struct SignPayerProofFnRef(SignPayerProofFn);
impl rustSignPayerProofFn for SignPayerProofFnRef {
	fn sign_payer_proof(&self, mut message: &lightning::offers::payer_proof::UnsignedPayerProof) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = (self.0.sign_payer_proof)(self.0.this_arg, &crate::lightning::offers::payer_proof::UnsignedPayerProof { inner: unsafe { ObjOps::nonnull_ptr_to_inner((message as *const lightning::offers::payer_proof::UnsignedPayerProof<>) as *mut _) }, is_owned: false });
		let mut local_ret = match ret.result_ok { true => Ok( { (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_rust() }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
}

// We're essentially a pointer already, or at least a set of pointers, so allow us to be used
// directly as a Deref trait in higher-level structs:
impl core::ops::Deref for SignPayerProofFn {
	type Target = SignPayerProofFnRef;
	fn deref(&self) -> &Self::Target {
		unsafe { &*(self as *const _ as *const SignPayerProofFnRef) }
	}
}
impl core::ops::DerefMut for SignPayerProofFn {
	fn deref_mut(&mut self) -> &mut SignPayerProofFnRef {
		unsafe { &mut *(self as *mut _ as *mut SignPayerProofFnRef) }
	}
}
/// Calls the free function if one is set
#[no_mangle]
pub extern "C" fn SignPayerProofFn_free(this_ptr: SignPayerProofFn) { }
impl Drop for SignPayerProofFn {
	fn drop(&mut self) {
		if let Some(f) = self.free {
			f(self.this_arg);
		}
	}
}
/// The payment preimage proving the invoice was paid.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_payment_preimage(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::ThirtyTwoBytes {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.payment_preimage();
	crate::c_types::ThirtyTwoBytes { data: ret.0 }
}

/// The payer's public key (who paid).
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_payer_signing_pubkey(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::PublicKey {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.payer_signing_pubkey();
	crate::c_types::PublicKey::from_rust(&ret)
}

/// The issuer's signing public key (the key that signed the invoice).
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_issuer_signing_pubkey(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::PublicKey {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.issuer_signing_pubkey();
	crate::c_types::PublicKey::from_rust(&ret)
}

/// The payment hash.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_payment_hash(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::ThirtyTwoBytes {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.payment_hash();
	crate::c_types::ThirtyTwoBytes { data: ret.0 }
}

/// The invoice signature over the merkle root.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_invoice_signature(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::SchnorrSignature {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.invoice_signature();
	crate::c_types::SchnorrSignature::from_rust(&ret)
}

/// The payer's schnorr signature proving who authorized the payment.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_proof_signature(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::SchnorrSignature {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.proof_signature();
	crate::c_types::SchnorrSignature::from_rust(&ret)
}

/// The disclosed offer description, if included in the proof.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_offer_description(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::lightning_types::string::PrintableString {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.offer_description();
	let mut local_ret = crate::lightning_types::string::PrintableString { inner: if ret.is_none() { core::ptr::null_mut() } else {  { ObjOps::heap_alloc((ret.unwrap())) } }, is_owned: true };
	local_ret
}

/// The disclosed offer issuer, if included in the proof.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_offer_issuer(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::lightning_types::string::PrintableString {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.offer_issuer();
	let mut local_ret = crate::lightning_types::string::PrintableString { inner: if ret.is_none() { core::ptr::null_mut() } else {  { ObjOps::heap_alloc((ret.unwrap())) } }, is_owned: true };
	local_ret
}

/// The disclosed invoice amount, if included in the proof.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_invoice_amount_msats(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::derived::COption_u64Z {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.invoice_amount_msats();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_u64Z::None } else { crate::c_types::derived::COption_u64Z::Some( { ret.unwrap() }) };
	local_ret
}

/// The disclosed invoice creation time, if included in the proof.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_invoice_created_at(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::derived::COption_u64Z {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.invoice_created_at();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_u64Z::None } else { crate::c_types::derived::COption_u64Z::Some( { ret.unwrap().as_secs() }) };
	local_ret
}

/// A note the payer attached to this proof, if any.
///
/// This is distinct from [`InvoiceRequest::payer_note`]: the invoice-request note is
/// sent to the payee at payment time, while this note is scoped to the proof and is
/// committed to by the [`proof_signature`] alongside the invoice's merkle root.
///
/// [`InvoiceRequest::payer_note`]: crate::offers::invoice_request::InvoiceRequest::payer_note
/// [`proof_signature`]: Self::proof_signature
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_proof_note(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::lightning_types::string::PrintableString {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.proof_note();
	let mut local_ret = crate::lightning_types::string::PrintableString { inner: if ret.is_none() { core::ptr::null_mut() } else {  { ObjOps::heap_alloc((ret.unwrap())) } }, is_owned: true };
	local_ret
}

/// The merkle root of the original invoice.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_merkle_root(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::ThirtyTwoBytes {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.merkle_root();
	crate::c_types::ThirtyTwoBytes { data: *ret.as_ref() }
}

/// The raw bytes of the payer proof.
#[must_use]
#[no_mangle]
pub extern "C" fn PayerProof_bytes(this_arg: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::u8slice {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.bytes();
	let mut local_ret = crate::c_types::u8slice::from_slice(ret);
	local_ret
}

#[no_mangle]
/// Serialize the PayerProof object into a byte array which can be read by PayerProof_read
pub extern "C" fn PayerProof_write(obj: &crate::lightning::offers::payer_proof::PayerProof) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn PayerProof_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::offers::payer_proof::nativePayerProof) })
}
#[no_mangle]
/// Get the string representation of a PayerProof object
pub extern "C" fn PayerProof_to_str(o: &crate::lightning::offers::payer_proof::PayerProof) -> Str {
	alloc::format!("{}", o.get_native_ref()).into()
}
