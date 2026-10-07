// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for wallet integration with LDK.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning::util::wallet_utils::Input as nativeInputImport;
pub(crate) type nativeInput = nativeInputImport;

/// An input that must be included in a transaction when performing coin selection through
/// [`CoinSelectionSource::select_confirmed_utxos`]. It is guaranteed to be a SegWit input, so it
/// must have an empty [`TxIn::script_sig`] when spent.
///
/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
#[must_use]
#[repr(C)]
pub struct Input {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeInput,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for Input {
	type Target = nativeInput;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for Input { }
unsafe impl core::marker::Sync for Input { }
impl Drop for Input {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeInput>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the Input, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn Input_free(this_obj: Input) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Input_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeInput) };
}
#[allow(unused)]
impl Input {
	pub(crate) fn get_native_ref(&self) -> &'static nativeInput {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeInput {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeInput {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// The unique identifier of the input.
#[no_mangle]
pub extern "C" fn Input_get_outpoint(this_ptr: &Input) -> crate::lightning::chain::transaction::OutPoint {
	let mut inner_val = &mut Input::get_native_mut_ref(this_ptr).outpoint;
	crate::c_types::bitcoin_to_C_outpoint(inner_val)
}
/// The unique identifier of the input.
#[no_mangle]
pub extern "C" fn Input_set_outpoint(this_ptr: &mut Input, mut val: crate::lightning::chain::transaction::OutPoint) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.outpoint = crate::c_types::C_to_bitcoin_outpoint(val);
}
/// The UTXO being spent by the input.
#[no_mangle]
pub extern "C" fn Input_get_previous_utxo(this_ptr: &Input) -> crate::c_types::TxOut {
	let mut inner_val = &mut Input::get_native_mut_ref(this_ptr).previous_utxo;
	crate::c_types::TxOut::from_rust(inner_val)
}
/// The UTXO being spent by the input.
#[no_mangle]
pub extern "C" fn Input_set_previous_utxo(this_ptr: &mut Input, mut val: crate::c_types::TxOut) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.previous_utxo = val.into_rust();
}
/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and
/// [`TxIn::witness`], each with their lengths included, required to satisfy the output's
/// script.
///
/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
/// [`TxIn::witness`]: bitcoin::TxIn::witness
#[no_mangle]
pub extern "C" fn Input_get_satisfaction_weight(this_ptr: &Input) -> u64 {
	let mut inner_val = &mut Input::get_native_mut_ref(this_ptr).satisfaction_weight;
	*inner_val
}
/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and
/// [`TxIn::witness`], each with their lengths included, required to satisfy the output's
/// script.
///
/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
/// [`TxIn::witness`]: bitcoin::TxIn::witness
#[no_mangle]
pub extern "C" fn Input_set_satisfaction_weight(this_ptr: &mut Input, mut val: u64) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.satisfaction_weight = val;
}
/// Constructs a new Input given each field
#[must_use]
#[no_mangle]
pub extern "C" fn Input_new(mut outpoint_arg: crate::lightning::chain::transaction::OutPoint, mut previous_utxo_arg: crate::c_types::TxOut, mut satisfaction_weight_arg: u64) -> Input {
	Input { inner: ObjOps::heap_alloc(nativeInput {
		outpoint: crate::c_types::C_to_bitcoin_outpoint(outpoint_arg),
		previous_utxo: previous_utxo_arg.into_rust(),
		satisfaction_weight: satisfaction_weight_arg,
	}), is_owned: true }
}
impl Clone for Input {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeInput>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Input_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeInput) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the Input
pub extern "C" fn Input_clone(orig: &Input) -> Input {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a Input object
pub extern "C" fn Input_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::util::wallet_utils::Input }).into()}
/// Generates a non-cryptographic 64-bit hash of the Input.
#[no_mangle]
pub extern "C" fn Input_hash(o: &Input) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two Inputs contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn Input_eq(a: &Input, b: &Input) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning::util::wallet_utils::Utxo as nativeUtxoImport;
pub(crate) type nativeUtxo = nativeUtxoImport;

/// An unspent transaction output that is available to spend resulting from a successful
/// [`CoinSelection`] attempt.
#[must_use]
#[repr(C)]
pub struct Utxo {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeUtxo,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for Utxo {
	type Target = nativeUtxo;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for Utxo { }
unsafe impl core::marker::Sync for Utxo { }
impl Drop for Utxo {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeUtxo>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the Utxo, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn Utxo_free(this_obj: Utxo) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Utxo_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeUtxo) };
}
#[allow(unused)]
impl Utxo {
	pub(crate) fn get_native_ref(&self) -> &'static nativeUtxo {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeUtxo {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeUtxo {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// The unique identifier of the output.
#[no_mangle]
pub extern "C" fn Utxo_get_outpoint(this_ptr: &Utxo) -> crate::lightning::chain::transaction::OutPoint {
	let mut inner_val = &mut Utxo::get_native_mut_ref(this_ptr).outpoint;
	crate::c_types::bitcoin_to_C_outpoint(inner_val)
}
/// The unique identifier of the output.
#[no_mangle]
pub extern "C" fn Utxo_set_outpoint(this_ptr: &mut Utxo, mut val: crate::lightning::chain::transaction::OutPoint) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.outpoint = crate::c_types::C_to_bitcoin_outpoint(val);
}
/// The output to spend.
#[no_mangle]
pub extern "C" fn Utxo_get_output(this_ptr: &Utxo) -> crate::c_types::TxOut {
	let mut inner_val = &mut Utxo::get_native_mut_ref(this_ptr).output;
	crate::c_types::TxOut::from_rust(inner_val)
}
/// The output to spend.
#[no_mangle]
pub extern "C" fn Utxo_set_output(this_ptr: &mut Utxo, mut val: crate::c_types::TxOut) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.output = val.into_rust();
}
/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and [`TxIn::witness`], each
/// with their lengths included, required to satisfy the output's script. The weight consumed by
/// the input's `script_sig` must account for [`WITNESS_SCALE_FACTOR`].
///
/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
/// [`TxIn::witness`]: bitcoin::TxIn::witness
#[no_mangle]
pub extern "C" fn Utxo_get_satisfaction_weight(this_ptr: &Utxo) -> u64 {
	let mut inner_val = &mut Utxo::get_native_mut_ref(this_ptr).satisfaction_weight;
	*inner_val
}
/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and [`TxIn::witness`], each
/// with their lengths included, required to satisfy the output's script. The weight consumed by
/// the input's `script_sig` must account for [`WITNESS_SCALE_FACTOR`].
///
/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
/// [`TxIn::witness`]: bitcoin::TxIn::witness
#[no_mangle]
pub extern "C" fn Utxo_set_satisfaction_weight(this_ptr: &mut Utxo, mut val: u64) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.satisfaction_weight = val;
}
/// The sequence number to use in the [`TxIn`] when spending the UTXO.
///
/// [`TxIn`]: bitcoin::TxIn
#[no_mangle]
pub extern "C" fn Utxo_get_sequence(this_ptr: &Utxo) -> u32 {
	let mut inner_val = &mut Utxo::get_native_mut_ref(this_ptr).sequence;
	inner_val.0
}
/// The sequence number to use in the [`TxIn`] when spending the UTXO.
///
/// [`TxIn`]: bitcoin::TxIn
#[no_mangle]
pub extern "C" fn Utxo_set_sequence(this_ptr: &mut Utxo, mut val: u32) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.sequence = ::bitcoin::Sequence(val);
}
/// Constructs a new Utxo given each field
#[must_use]
#[no_mangle]
pub extern "C" fn Utxo_new(mut outpoint_arg: crate::lightning::chain::transaction::OutPoint, mut output_arg: crate::c_types::TxOut, mut satisfaction_weight_arg: u64, mut sequence_arg: u32) -> Utxo {
	Utxo { inner: ObjOps::heap_alloc(nativeUtxo {
		outpoint: crate::c_types::C_to_bitcoin_outpoint(outpoint_arg),
		output: output_arg.into_rust(),
		satisfaction_weight: satisfaction_weight_arg,
		sequence: ::bitcoin::Sequence(sequence_arg),
	}), is_owned: true }
}
impl Clone for Utxo {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeUtxo>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Utxo_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeUtxo) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the Utxo
pub extern "C" fn Utxo_clone(orig: &Utxo) -> Utxo {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a Utxo object
pub extern "C" fn Utxo_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::util::wallet_utils::Utxo }).into()}
/// Generates a non-cryptographic 64-bit hash of the Utxo.
#[no_mangle]
pub extern "C" fn Utxo_hash(o: &Utxo) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two Utxos contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn Utxo_eq(a: &Utxo, b: &Utxo) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
#[no_mangle]
/// Serialize the Utxo object into a byte array which can be read by Utxo_read
pub extern "C" fn Utxo_write(obj: &crate::lightning::util::wallet_utils::Utxo) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn Utxo_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::util::wallet_utils::nativeUtxo) })
}
#[no_mangle]
/// Read a Utxo from a byte array, created by Utxo_write
pub extern "C" fn Utxo_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_UtxoDecodeErrorZ {
	let res: Result<lightning::util::wallet_utils::Utxo, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::wallet_utils::Utxo { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// Returns a `Utxo` with the `satisfaction_weight` estimate for a legacy P2PKH output.
#[must_use]
#[no_mangle]
pub extern "C" fn Utxo_new_p2pkh(mut outpoint: crate::lightning::chain::transaction::OutPoint, mut value: u64, pubkey_hash: *const [u8; 20]) -> crate::lightning::util::wallet_utils::Utxo {
	let mut ret = lightning::util::wallet_utils::Utxo::new_p2pkh(crate::c_types::C_to_bitcoin_outpoint(outpoint), ::bitcoin::amount::Amount::from_sat(value), &bitcoin::PubkeyHash::from_raw_hash(bitcoin::hashes::Hash::from_byte_array(unsafe { *pubkey_hash }.clone())));
	crate::lightning::util::wallet_utils::Utxo { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Returns a `Utxo` with the `satisfaction_weight` estimate for a keypath spend of a SegWit v1 P2TR output.
#[must_use]
#[no_mangle]
pub extern "C" fn Utxo_new_v1_p2tr(mut outpoint: crate::lightning::chain::transaction::OutPoint, mut value: u64, mut tweaked_public_key: crate::c_types::TweakedPublicKey) -> crate::lightning::util::wallet_utils::Utxo {
	let mut ret = lightning::util::wallet_utils::Utxo::new_v1_p2tr(crate::c_types::C_to_bitcoin_outpoint(outpoint), ::bitcoin::amount::Amount::from_sat(value), tweaked_public_key.into_rust());
	crate::lightning::util::wallet_utils::Utxo { inner: ObjOps::heap_alloc(ret), is_owned: true }
}


use lightning::util::wallet_utils::ConfirmedUtxo as nativeConfirmedUtxoImport;
pub(crate) type nativeConfirmedUtxo = nativeConfirmedUtxoImport;

/// An unspent transaction output with at least one confirmation.
///
/// Can be used as an input to contribute to a channel's funding transaction either when using the
/// v2 channel establishment protocol or when splicing.
#[must_use]
#[repr(C)]
pub struct ConfirmedUtxo {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeConfirmedUtxo,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for ConfirmedUtxo {
	type Target = nativeConfirmedUtxo;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for ConfirmedUtxo { }
unsafe impl core::marker::Sync for ConfirmedUtxo { }
impl Drop for ConfirmedUtxo {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeConfirmedUtxo>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the ConfirmedUtxo, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_free(this_obj: ConfirmedUtxo) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ConfirmedUtxo_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeConfirmedUtxo) };
}
#[allow(unused)]
impl ConfirmedUtxo {
	pub(crate) fn get_native_ref(&self) -> &'static nativeConfirmedUtxo {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeConfirmedUtxo {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeConfirmedUtxo {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a ConfirmedUtxo object
pub extern "C" fn ConfirmedUtxo_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::util::wallet_utils::ConfirmedUtxo }).into()}
impl Clone for ConfirmedUtxo {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeConfirmedUtxo>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ConfirmedUtxo_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeConfirmedUtxo) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the ConfirmedUtxo
pub extern "C" fn ConfirmedUtxo_clone(orig: &ConfirmedUtxo) -> ConfirmedUtxo {
	Clone::clone(orig)
}
/// Generates a non-cryptographic 64-bit hash of the ConfirmedUtxo.
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_hash(o: &ConfirmedUtxo) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two ConfirmedUtxos contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_eq(a: &ConfirmedUtxo, b: &ConfirmedUtxo) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
#[no_mangle]
/// Serialize the ConfirmedUtxo object into a byte array which can be read by ConfirmedUtxo_read
pub extern "C" fn ConfirmedUtxo_write(obj: &crate::lightning::util::wallet_utils::ConfirmedUtxo) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn ConfirmedUtxo_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::util::wallet_utils::nativeConfirmedUtxo) })
}
#[no_mangle]
/// Read a ConfirmedUtxo from a byte array, created by ConfirmedUtxo_write
pub extern "C" fn ConfirmedUtxo_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_ConfirmedUtxoDecodeErrorZ {
	let res: Result<lightning::util::wallet_utils::ConfirmedUtxo, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// Creates an input spending a P2WPKH output from the given `prevtx` at index `vout`.
///
/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
/// by [`set_sequence`].
///
/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
///
/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
/// [`set_sequence`]: Self::set_sequence
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_new_p2wpkh(mut prevtx: crate::c_types::Transaction, mut vout: u32) -> crate::c_types::derived::CResult_ConfirmedUtxoNoneZ {
	let mut ret = lightning::util::wallet_utils::ConfirmedUtxo::new_p2wpkh(prevtx.into_bitcoin(), vout);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}

/// Creates an input spending a P2WSH output from the given `prevtx` at index `vout`.
///
/// Requires passing the weight of witness needed to satisfy the output's script.
///
/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
/// by [`set_sequence`].
///
/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
///
/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
/// [`set_sequence`]: Self::set_sequence
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_new_p2wsh(mut prevtx: crate::c_types::Transaction, mut vout: u32, mut witness_weight: u64) -> crate::c_types::derived::CResult_ConfirmedUtxoNoneZ {
	let mut ret = lightning::util::wallet_utils::ConfirmedUtxo::new_p2wsh(prevtx.into_bitcoin(), vout, ::bitcoin::Weight::from_wu(witness_weight));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}

/// Creates an input spending a P2TR output from the given `prevtx` at index `vout`.
///
/// This is meant for inputs spending a taproot output using the key path. See
/// [`new_p2tr_script_spend`] for when spending using a script path.
///
/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
/// by [`set_sequence`].
///
/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
///
/// [`new_p2tr_script_spend`]: Self::new_p2tr_script_spend
///
/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
/// [`set_sequence`]: Self::set_sequence
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_new_p2tr_key_spend(mut prevtx: crate::c_types::Transaction, mut vout: u32) -> crate::c_types::derived::CResult_ConfirmedUtxoNoneZ {
	let mut ret = lightning::util::wallet_utils::ConfirmedUtxo::new_p2tr_key_spend(prevtx.into_bitcoin(), vout);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}

/// Creates an input spending a P2TR output from the given `prevtx` at index `vout`.
///
/// Requires passing the weight of witness needed to satisfy a script path of the taproot
/// output. See [`new_p2tr_key_spend`] for when spending using the key path.
///
/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
/// by [`set_sequence`].
///
/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
///
/// [`new_p2tr_key_spend`]: Self::new_p2tr_key_spend
///
/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
/// [`set_sequence`]: Self::set_sequence
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_new_p2tr_script_spend(mut prevtx: crate::c_types::Transaction, mut vout: u32, mut witness_weight: u64) -> crate::c_types::derived::CResult_ConfirmedUtxoNoneZ {
	let mut ret = lightning::util::wallet_utils::ConfirmedUtxo::new_p2tr_script_spend(prevtx.into_bitcoin(), vout, ::bitcoin::Weight::from_wu(witness_weight));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}

/// The outpoint of the UTXO being spent.
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_outpoint(this_arg: &crate::lightning::util::wallet_utils::ConfirmedUtxo) -> crate::lightning::chain::transaction::OutPoint {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.outpoint();
	crate::c_types::bitcoin_to_C_outpoint(&ret)
}

/// The unspent output.
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_output(this_arg: &crate::lightning::util::wallet_utils::ConfirmedUtxo) -> crate::c_types::TxOut {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.output();
	crate::c_types::TxOut::from_rust(ret)
}

/// The sequence number to use in the [`TxIn`].
///
/// [`TxIn`]: bitcoin::TxIn
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_sequence(this_arg: &crate::lightning::util::wallet_utils::ConfirmedUtxo) -> u32 {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.sequence();
	ret.0
}

/// Sets the sequence number to use in the [`TxIn`].
///
/// [`TxIn`]: bitcoin::TxIn
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_set_sequence(this_arg: &mut crate::lightning::util::wallet_utils::ConfirmedUtxo, mut sequence: u32) {
	unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::util::wallet_utils::nativeConfirmedUtxo)) }.set_sequence(::bitcoin::Sequence(sequence))
}

/// Converts the [`ConfirmedUtxo`] into a [`Utxo`].
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_into_utxo(this_arg: &crate::lightning::util::wallet_utils::ConfirmedUtxo) -> crate::lightning::util::wallet_utils::Utxo {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().into_utxo();
	crate::lightning::util::wallet_utils::Utxo { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Converts the [`ConfirmedUtxo`] into a [`TxOut`].
#[must_use]
#[no_mangle]
pub extern "C" fn ConfirmedUtxo_into_output(this_arg: &crate::lightning::util::wallet_utils::ConfirmedUtxo) -> crate::c_types::TxOut {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().into_output();
	crate::c_types::TxOut::from_rust(&ret)
}


use lightning::util::wallet_utils::CoinSelection as nativeCoinSelectionImport;
pub(crate) type nativeCoinSelection = nativeCoinSelectionImport;

/// The result of a successful coin selection attempt for a transaction requiring additional UTXOs
/// to cover its fees.
#[must_use]
#[repr(C)]
pub struct CoinSelection {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeCoinSelection,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for CoinSelection {
	type Target = nativeCoinSelection;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for CoinSelection { }
unsafe impl core::marker::Sync for CoinSelection { }
impl Drop for CoinSelection {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeCoinSelection>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the CoinSelection, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn CoinSelection_free(this_obj: CoinSelection) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn CoinSelection_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeCoinSelection) };
}
#[allow(unused)]
impl CoinSelection {
	pub(crate) fn get_native_ref(&self) -> &'static nativeCoinSelection {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeCoinSelection {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeCoinSelection {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// The set of UTXOs (with at least 1 confirmation) to spend and use within a transaction
/// requiring additional fees.
#[no_mangle]
pub extern "C" fn CoinSelection_get_confirmed_utxos(this_ptr: &CoinSelection) -> crate::c_types::derived::CVec_ConfirmedUtxoZ {
	let mut inner_val = &mut CoinSelection::get_native_mut_ref(this_ptr).confirmed_utxos;
	let mut local_inner_val = Vec::new(); for item in inner_val.iter() { local_inner_val.push( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: unsafe { ObjOps::nonnull_ptr_to_inner((item as *const lightning::util::wallet_utils::ConfirmedUtxo<>) as *mut _) }, is_owned: false } }); };
	local_inner_val.into()
}
/// The set of UTXOs (with at least 1 confirmation) to spend and use within a transaction
/// requiring additional fees.
#[no_mangle]
pub extern "C" fn CoinSelection_set_confirmed_utxos(this_ptr: &mut CoinSelection, mut val: crate::c_types::derived::CVec_ConfirmedUtxoZ) {
	let mut local_val = Vec::new(); for mut item in val.into_rust().drain(..) { local_val.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.confirmed_utxos = local_val;
}
/// An additional output tracking whether any change remained after coin selection. This output
/// should always have a value above dust for its given `script_pubkey`. It should not be
/// spent until the transaction it belongs to confirms to ensure mempool descendant limits are
/// not met. This implies no other party should be able to spend it except us.
#[no_mangle]
pub extern "C" fn CoinSelection_get_change_output(this_ptr: &CoinSelection) -> crate::c_types::derived::COption_TxOutZ {
	let mut inner_val = &mut CoinSelection::get_native_mut_ref(this_ptr).change_output;
	let mut local_inner_val = if inner_val.is_none() { crate::c_types::derived::COption_TxOutZ::None } else { crate::c_types::derived::COption_TxOutZ::Some(/* WARNING: CLONING CONVERSION HERE! &Option<Enum> is otherwise un-expressable. */ { crate::c_types::TxOut::from_rust(&(*inner_val.as_ref().unwrap()).clone()) }) };
	local_inner_val
}
/// An additional output tracking whether any change remained after coin selection. This output
/// should always have a value above dust for its given `script_pubkey`. It should not be
/// spent until the transaction it belongs to confirms to ensure mempool descendant limits are
/// not met. This implies no other party should be able to spend it except us.
#[no_mangle]
pub extern "C" fn CoinSelection_set_change_output(this_ptr: &mut CoinSelection, mut val: crate::c_types::derived::COption_TxOutZ) {
	let mut local_val = { /*val*/ let val_opt = val; if val_opt.is_none() { None } else { Some({ { { val_opt.take() }.into_rust() }})} };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.change_output = local_val;
}
/// Constructs a new CoinSelection given each field
#[must_use]
#[no_mangle]
pub extern "C" fn CoinSelection_new(mut confirmed_utxos_arg: crate::c_types::derived::CVec_ConfirmedUtxoZ, mut change_output_arg: crate::c_types::derived::COption_TxOutZ) -> CoinSelection {
	let mut local_confirmed_utxos_arg = Vec::new(); for mut item in confirmed_utxos_arg.into_rust().drain(..) { local_confirmed_utxos_arg.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	let mut local_change_output_arg = { /*change_output_arg*/ let change_output_arg_opt = change_output_arg; if change_output_arg_opt.is_none() { None } else { Some({ { { change_output_arg_opt.take() }.into_rust() }})} };
	CoinSelection { inner: ObjOps::heap_alloc(nativeCoinSelection {
		confirmed_utxos: local_confirmed_utxos_arg,
		change_output: local_change_output_arg,
	}), is_owned: true }
}
impl Clone for CoinSelection {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeCoinSelection>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn CoinSelection_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeCoinSelection) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the CoinSelection
pub extern "C" fn CoinSelection_clone(orig: &CoinSelection) -> CoinSelection {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a CoinSelection object
pub extern "C" fn CoinSelection_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::util::wallet_utils::CoinSelection }).into()}
/// An alternative to [`CoinSelectionSourceSync`] that can be implemented and used along
/// [`WalletSync`] to provide a default implementation to [`CoinSelectionSourceSync`].
///
/// For an asynchronous version of this trait, see [`WalletSource`].
#[repr(C)]
pub struct WalletSourceSync {
	/// An opaque pointer which is passed to your function implementations as an argument.
	/// This has no meaning in the LDK, and can be NULL or any other value.
	pub this_arg: *mut c_void,
	/// Returns all UTXOs, with at least 1 confirmation each, that are available to spend.
	pub list_confirmed_utxos: extern "C" fn (this_arg: *const c_void) -> crate::c_types::derived::CResult_CVec_UtxoZNoneZ,
	/// Returns the previous transaction containing the UTXO referenced by the outpoint.
	pub get_prevtx: extern "C" fn (this_arg: *const c_void, outpoint: crate::lightning::chain::transaction::OutPoint) -> crate::c_types::derived::CResult_TransactionNoneZ,
	/// Returns a script to use for change above dust resulting from a successful coin selection
	/// attempt.
	pub get_change_script: extern "C" fn (this_arg: *const c_void) -> crate::c_types::derived::CResult_CVec_u8ZNoneZ,
	/// Signs and provides the full [`TxIn::script_sig`] and [`TxIn::witness`] for all inputs within
	/// the transaction known to the wallet (i.e., any provided via
	/// [`WalletSource::list_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	pub sign_psbt: extern "C" fn (this_arg: *const c_void, psbt: crate::c_types::derived::CVec_u8Z) -> crate::c_types::derived::CResult_TransactionNoneZ,
	/// Called, if set, after this WalletSourceSync has been cloned into a duplicate object.
	/// The new WalletSourceSync is provided, and should be mutated as needed to perform a
	/// deep copy of the object pointed to by this_arg or avoid any double-freeing.
	pub cloned: Option<extern "C" fn (new_WalletSourceSync: &mut WalletSourceSync)>,
	/// Frees any resources associated with this object given its this_arg pointer.
	/// Does not need to free the outer struct containing function pointers and may be NULL is no resources need to be freed.
	pub free: Option<extern "C" fn(this_arg: *mut c_void)>,
}
unsafe impl Send for WalletSourceSync {}
unsafe impl Sync for WalletSourceSync {}
#[allow(unused)]
pub(crate) fn WalletSourceSync_clone_fields(orig: &WalletSourceSync) -> WalletSourceSync {
	WalletSourceSync {
		this_arg: orig.this_arg,
		list_confirmed_utxos: Clone::clone(&orig.list_confirmed_utxos),
		get_prevtx: Clone::clone(&orig.get_prevtx),
		get_change_script: Clone::clone(&orig.get_change_script),
		sign_psbt: Clone::clone(&orig.sign_psbt),
		cloned: Clone::clone(&orig.cloned),
		free: Clone::clone(&orig.free),
	}
}
#[no_mangle]
/// Creates a copy of a WalletSourceSync
pub extern "C" fn WalletSourceSync_clone(orig: &WalletSourceSync) -> WalletSourceSync {
	let mut res = WalletSourceSync_clone_fields(orig);
	if let Some(f) = orig.cloned { (f)(&mut res) };
	res
}
impl Clone for WalletSourceSync {
	fn clone(&self) -> Self {
		WalletSourceSync_clone(self)
	}
}
impl Clone for WalletSourceSyncRef {
	fn clone(&self) -> Self {
		Self(WalletSourceSync_clone(&self.0))
	}
}

use lightning::util::wallet_utils::WalletSourceSync as rustWalletSourceSync;
impl rustWalletSourceSync for WalletSourceSync {
	fn list_confirmed_utxos(&self) -> Result<Vec<lightning::util::wallet_utils::Utxo>, ()> {
		let mut ret = (self.list_confirmed_utxos)(self.this_arg);
		let mut local_ret = match ret.result_ok { true => Ok( { let mut local_ret_0 = Vec::new(); for mut item in (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_rust().drain(..) { local_ret_0.push( { *unsafe { Box::from_raw(item.take_inner()) } }); }; local_ret_0 }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
	fn get_prevtx(&self, mut outpoint: bitcoin::OutPoint) -> Result<bitcoin::Transaction, ()> {
		let mut ret = (self.get_prevtx)(self.this_arg, crate::c_types::bitcoin_to_C_outpoint(&outpoint));
		let mut local_ret = match ret.result_ok { true => Ok( { (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_bitcoin() }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
	fn get_change_script(&self) -> Result<bitcoin::ScriptBuf, ()> {
		let mut ret = (self.get_change_script)(self.this_arg);
		let mut local_ret = match ret.result_ok { true => Ok( { ::bitcoin::script::ScriptBuf::from((*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_rust()) }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
	fn sign_psbt(&self, mut psbt: bitcoin::Psbt) -> Result<bitcoin::Transaction, ()> {
		let mut ret = (self.sign_psbt)(self.this_arg, psbt.serialize().into());
		let mut local_ret = match ret.result_ok { true => Ok( { (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_bitcoin() }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
}

pub struct WalletSourceSyncRef(WalletSourceSync);
impl rustWalletSourceSync for WalletSourceSyncRef {
	fn list_confirmed_utxos(&self) -> Result<Vec<lightning::util::wallet_utils::Utxo>, ()> {
		let mut ret = (self.0.list_confirmed_utxos)(self.0.this_arg);
		let mut local_ret = match ret.result_ok { true => Ok( { let mut local_ret_0 = Vec::new(); for mut item in (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_rust().drain(..) { local_ret_0.push( { *unsafe { Box::from_raw(item.take_inner()) } }); }; local_ret_0 }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
	fn get_prevtx(&self, mut outpoint: bitcoin::OutPoint) -> Result<bitcoin::Transaction, ()> {
		let mut ret = (self.0.get_prevtx)(self.0.this_arg, crate::c_types::bitcoin_to_C_outpoint(&outpoint));
		let mut local_ret = match ret.result_ok { true => Ok( { (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_bitcoin() }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
	fn get_change_script(&self) -> Result<bitcoin::ScriptBuf, ()> {
		let mut ret = (self.0.get_change_script)(self.0.this_arg);
		let mut local_ret = match ret.result_ok { true => Ok( { ::bitcoin::script::ScriptBuf::from((*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_rust()) }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
	fn sign_psbt(&self, mut psbt: bitcoin::Psbt) -> Result<bitcoin::Transaction, ()> {
		let mut ret = (self.0.sign_psbt)(self.0.this_arg, psbt.serialize().into());
		let mut local_ret = match ret.result_ok { true => Ok( { (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_bitcoin() }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
}

// We're essentially a pointer already, or at least a set of pointers, so allow us to be used
// directly as a Deref trait in higher-level structs:
impl core::ops::Deref for WalletSourceSync {
	type Target = WalletSourceSyncRef;
	fn deref(&self) -> &Self::Target {
		unsafe { &*(self as *const _ as *const WalletSourceSyncRef) }
	}
}
impl core::ops::DerefMut for WalletSourceSync {
	fn deref_mut(&mut self) -> &mut WalletSourceSyncRef {
		unsafe { &mut *(self as *mut _ as *mut WalletSourceSyncRef) }
	}
}
/// Calls the free function if one is set
#[no_mangle]
pub extern "C" fn WalletSourceSync_free(this_ptr: WalletSourceSync) { }
impl Drop for WalletSourceSync {
	fn drop(&mut self) {
		if let Some(f) = self.free {
			f(self.this_arg);
		}
	}
}

use lightning::util::wallet_utils::WalletSync as nativeWalletSyncImport;
pub(crate) type nativeWalletSync = nativeWalletSyncImport<crate::lightning::util::wallet_utils::WalletSourceSync, crate::lightning::util::logger::Logger, >;

/// A wrapper over [`WalletSourceSync`] that implements [`CoinSelectionSourceSync`] by preferring
/// UTXOs that would avoid conflicting double spends. If not enough UTXOs are available to do so,
/// conflicting double spends may happen.
///
/// For an asynchronous version of this wrapper, see [`Wallet`].
#[must_use]
#[repr(C)]
pub struct WalletSync {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeWalletSync,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for WalletSync {
	type Target = nativeWalletSync;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for WalletSync { }
unsafe impl core::marker::Sync for WalletSync { }
impl Drop for WalletSync {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeWalletSync>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the WalletSync, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn WalletSync_free(this_obj: WalletSync) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn WalletSync_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeWalletSync) };
}
#[allow(unused)]
impl WalletSync {
	pub(crate) fn get_native_ref(&self) -> &'static nativeWalletSync {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeWalletSync {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeWalletSync {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for WalletSync {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeWalletSync>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn WalletSync_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeWalletSync) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the WalletSync
pub extern "C" fn WalletSync_clone(orig: &WalletSync) -> WalletSync {
	Clone::clone(orig)
}
/// Constructs a new [`WalletSync`] instance.
#[must_use]
#[no_mangle]
pub extern "C" fn WalletSync_new(mut source: crate::lightning::util::wallet_utils::WalletSourceSync, mut logger: crate::lightning::util::logger::Logger) -> crate::lightning::util::wallet_utils::WalletSync {
	let mut ret = lightning::util::wallet_utils::WalletSync::new(source, logger);
	crate::lightning::util::wallet_utils::WalletSync { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

impl From<nativeWalletSync> for crate::lightning::util::wallet_utils::CoinSelectionSourceSync {
	fn from(obj: nativeWalletSync) -> Self {
		let rust_obj = crate::lightning::util::wallet_utils::WalletSync { inner: ObjOps::heap_alloc(obj), is_owned: true };
		let mut ret = WalletSync_as_CoinSelectionSourceSync(&rust_obj);
		// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn
		core::mem::forget(rust_obj);
		ret.free = Some(WalletSync_free_void);
		ret
	}
}
/// Constructs a new CoinSelectionSourceSync which calls the relevant methods on this_arg.
/// This copies the `inner` pointer in this_arg and thus the returned CoinSelectionSourceSync must be freed before this_arg is
#[no_mangle]
pub extern "C" fn WalletSync_as_CoinSelectionSourceSync(this_arg: &WalletSync) -> crate::lightning::util::wallet_utils::CoinSelectionSourceSync {
	crate::lightning::util::wallet_utils::CoinSelectionSourceSync {
		this_arg: unsafe { ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void },
		free: None,
		select_confirmed_utxos: WalletSync_CoinSelectionSourceSync_select_confirmed_utxos,
		sign_psbt: WalletSync_CoinSelectionSourceSync_sign_psbt,
		cloned: Some(CoinSelectionSourceSync_WalletSync_cloned),
	}
}

#[must_use]
extern "C" fn WalletSync_CoinSelectionSourceSync_select_confirmed_utxos(this_arg: *const c_void, mut claim_id: crate::c_types::derived::COption_ThirtyTwoBytesZ, mut must_spend: crate::c_types::derived::CVec_InputZ, mut must_pay_to: crate::c_types::derived::CVec_TxOutZ, mut target_feerate_sat_per_1000_weight: u32, mut max_tx_weight: u64) -> crate::c_types::derived::CResult_CoinSelectionNoneZ {
	let mut local_claim_id = { /*claim_id*/ let claim_id_opt = claim_id; if claim_id_opt.is_none() { None } else { Some({ { ::lightning::chain::ClaimId({ claim_id_opt.take() }.data) }})} };
	let mut local_must_spend = Vec::new(); for mut item in must_spend.into_rust().drain(..) { local_must_spend.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	let mut local_must_pay_to = Vec::new(); for mut item in must_pay_to.into_rust().drain(..) { local_must_pay_to.push( { item.into_rust() }); };
	let mut ret = <nativeWalletSync as lightning::util::wallet_utils::CoinSelectionSourceSync>::select_confirmed_utxos(unsafe { &mut *(this_arg as *mut nativeWalletSync) }, local_claim_id, local_must_spend, &local_must_pay_to[..], target_feerate_sat_per_1000_weight, max_tx_weight);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::util::wallet_utils::CoinSelection { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}
#[must_use]
extern "C" fn WalletSync_CoinSelectionSourceSync_sign_psbt(this_arg: *const c_void, mut psbt: crate::c_types::derived::CVec_u8Z) -> crate::c_types::derived::CResult_TransactionNoneZ {
	let mut ret = <nativeWalletSync as lightning::util::wallet_utils::CoinSelectionSourceSync>::sign_psbt(unsafe { &mut *(this_arg as *mut nativeWalletSync) }, ::bitcoin::Psbt::deserialize(psbt.as_slice()).expect("Invalid PSBT format"));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::c_types::Transaction::from_bitcoin(&o) }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}
extern "C" fn CoinSelectionSourceSync_WalletSync_cloned(new_obj: &mut crate::lightning::util::wallet_utils::CoinSelectionSourceSync) {
	new_obj.this_arg = WalletSync_clone_void(new_obj.this_arg);
	new_obj.free = Some(WalletSync_free_void);
}

/// An abstraction over a bitcoin wallet that can perform coin selection over a set of UTXOs and can
/// sign for them. The coin selection method aims to mimic Bitcoin Core's `fundrawtransaction` RPC,
/// which most wallets should be able to satisfy. Otherwise, consider implementing
/// [`WalletSourceSync`], which can provide a default implementation of this trait when used with
/// [`WalletSync`].
///
/// For an asynchronous version of this trait, see [`CoinSelectionSource`].
#[repr(C)]
pub struct CoinSelectionSourceSync {
	/// An opaque pointer which is passed to your function implementations as an argument.
	/// This has no meaning in the LDK, and can be NULL or any other value.
	pub this_arg: *mut c_void,
	/// Performs coin selection of a set of UTXOs, with at least 1 confirmation each, that are
	/// available to spend. Implementations are free to pick their coin selection algorithm of
	/// choice, as long as the following requirements are met:
	///
	/// 1. `must_spend` contains a set of [`Input`]s that must be included in the transaction
	///    throughout coin selection, but must not be returned as part of the result.
	/// 2. `must_pay_to` contains a set of [`TxOut`]s that must be included in the transaction
	///    throughout coin selection. In some cases, like when funding an anchor transaction, this
	///    set is empty. Implementations should ensure they handle this correctly on their end,
	///    e.g., Bitcoin Core's `fundrawtransaction` RPC requires at least one output to be
	///    provided, in which case a zero-value empty OP_RETURN output can be used instead.
	/// 3. Enough inputs must be selected/contributed for the resulting transaction (including the
	///    inputs and outputs noted above) to meet `target_feerate_sat_per_1000_weight`.
	/// 4. The final transaction must have a weight smaller than `max_tx_weight`; if this
	///    constraint can't be met, return an `Err`. In the case of counterparty-signed HTLC
	///    transactions, we will remove a chunk of HTLCs and try your algorithm again. As for
	///    anchor transactions, we will try your coin selection again with the same input-output
	///    set when you call [`ChannelMonitor::rebroadcast_pending_claims`], as anchor transactions
	///    cannot be downsized.
	///
	/// Implementations must take note that [`Input::satisfaction_weight`] only tracks the weight of
	/// the input's `script_sig` and `witness`. Some wallets, like Bitcoin Core's, may require
	/// providing the full input weight. Failing to do so may lead to underestimating fee bumps and
	/// delaying block inclusion.
	///
	/// The `claim_id` must map to the set of external UTXOs assigned to the claim, such that they
	/// can be re-used within new fee-bumped iterations of the original claiming transaction,
	/// ensuring that claims don't double spend each other. If a specific `claim_id` has never had a
	/// transaction associated with it, and all of the available UTXOs have already been assigned to
	/// other claims, implementations must be willing to double spend their UTXOs. The choice of
	/// which UTXOs to double spend is left to the implementation, but it must strive to keep the
	/// set of other claims being double spent to a minimum.
	///
	/// [`ChannelMonitor::rebroadcast_pending_claims`]: crate::chain::channelmonitor::ChannelMonitor::rebroadcast_pending_claims
	pub select_confirmed_utxos: extern "C" fn (this_arg: *const c_void, claim_id: crate::c_types::derived::COption_ThirtyTwoBytesZ, must_spend: crate::c_types::derived::CVec_InputZ, must_pay_to: crate::c_types::derived::CVec_TxOutZ, target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> crate::c_types::derived::CResult_CoinSelectionNoneZ,
	/// Signs and provides the full witness for all inputs within the transaction known to the
	/// trait (i.e., any provided via [`CoinSelectionSourceSync::select_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	pub sign_psbt: extern "C" fn (this_arg: *const c_void, psbt: crate::c_types::derived::CVec_u8Z) -> crate::c_types::derived::CResult_TransactionNoneZ,
	/// Called, if set, after this CoinSelectionSourceSync has been cloned into a duplicate object.
	/// The new CoinSelectionSourceSync is provided, and should be mutated as needed to perform a
	/// deep copy of the object pointed to by this_arg or avoid any double-freeing.
	pub cloned: Option<extern "C" fn (new_CoinSelectionSourceSync: &mut CoinSelectionSourceSync)>,
	/// Frees any resources associated with this object given its this_arg pointer.
	/// Does not need to free the outer struct containing function pointers and may be NULL is no resources need to be freed.
	pub free: Option<extern "C" fn(this_arg: *mut c_void)>,
}
unsafe impl Send for CoinSelectionSourceSync {}
unsafe impl Sync for CoinSelectionSourceSync {}
#[allow(unused)]
pub(crate) fn CoinSelectionSourceSync_clone_fields(orig: &CoinSelectionSourceSync) -> CoinSelectionSourceSync {
	CoinSelectionSourceSync {
		this_arg: orig.this_arg,
		select_confirmed_utxos: Clone::clone(&orig.select_confirmed_utxos),
		sign_psbt: Clone::clone(&orig.sign_psbt),
		cloned: Clone::clone(&orig.cloned),
		free: Clone::clone(&orig.free),
	}
}
#[no_mangle]
/// Creates a copy of a CoinSelectionSourceSync
pub extern "C" fn CoinSelectionSourceSync_clone(orig: &CoinSelectionSourceSync) -> CoinSelectionSourceSync {
	let mut res = CoinSelectionSourceSync_clone_fields(orig);
	if let Some(f) = orig.cloned { (f)(&mut res) };
	res
}
impl Clone for CoinSelectionSourceSync {
	fn clone(&self) -> Self {
		CoinSelectionSourceSync_clone(self)
	}
}
impl Clone for CoinSelectionSourceSyncRef {
	fn clone(&self) -> Self {
		Self(CoinSelectionSourceSync_clone(&self.0))
	}
}

use lightning::util::wallet_utils::CoinSelectionSourceSync as rustCoinSelectionSourceSync;
pub struct CoinSelectionSourceSyncRef(CoinSelectionSourceSync);
impl rustCoinSelectionSourceSync for CoinSelectionSourceSyncRef {
	fn select_confirmed_utxos(&self, mut claim_id: Option<lightning::chain::ClaimId>, mut must_spend: Vec<lightning::util::wallet_utils::Input>, mut must_pay_to: &[bitcoin::TxOut], mut target_feerate_sat_per_1000_weight: u32, mut max_tx_weight: u64) -> Result<lightning::util::wallet_utils::CoinSelection, ()> {
		let mut local_claim_id = if claim_id.is_none() { crate::c_types::derived::COption_ThirtyTwoBytesZ::None } else { crate::c_types::derived::COption_ThirtyTwoBytesZ::Some( { crate::c_types::ThirtyTwoBytes { data: claim_id.unwrap().0 } }) };
		let mut local_must_spend = Vec::new(); for mut item in must_spend.drain(..) { local_must_spend.push( { crate::lightning::util::wallet_utils::Input { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
		let mut local_must_pay_to_clone = Vec::new(); local_must_pay_to_clone.extend_from_slice(must_pay_to); let mut must_pay_to = local_must_pay_to_clone; let mut local_must_pay_to = Vec::new(); for mut item in must_pay_to.drain(..) { local_must_pay_to.push( { crate::c_types::TxOut::from_rust(&item) }); };
		let mut ret = (self.0.select_confirmed_utxos)(self.0.this_arg, local_claim_id, local_must_spend.into(), local_must_pay_to.into(), target_feerate_sat_per_1000_weight, max_tx_weight);
		let mut local_ret = match ret.result_ok { true => Ok( { *unsafe { Box::from_raw((*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).take_inner()) } }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
	fn sign_psbt(&self, mut psbt: bitcoin::Psbt) -> Result<bitcoin::Transaction, ()> {
		let mut ret = (self.0.sign_psbt)(self.0.this_arg, psbt.serialize().into());
		let mut local_ret = match ret.result_ok { true => Ok( { (*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.result)) }).into_bitcoin() }), false => Err( { () /*(*unsafe { Box::from_raw(<*mut _>::take_ptr(&mut ret.contents.err)) })*/ })};
		local_ret
	}
}

// We're essentially a pointer already, or at least a set of pointers, so allow us to be used
// directly as a Deref trait in higher-level structs:
impl core::ops::Deref for CoinSelectionSourceSync {
	type Target = CoinSelectionSourceSyncRef;
	fn deref(&self) -> &Self::Target {
		unsafe { &*(self as *const _ as *const CoinSelectionSourceSyncRef) }
	}
}
impl core::ops::DerefMut for CoinSelectionSourceSync {
	fn deref_mut(&mut self) -> &mut CoinSelectionSourceSyncRef {
		unsafe { &mut *(self as *mut _ as *mut CoinSelectionSourceSyncRef) }
	}
}
/// Calls the free function if one is set
#[no_mangle]
pub extern "C" fn CoinSelectionSourceSync_free(this_ptr: CoinSelectionSourceSync) { }
impl Drop for CoinSelectionSourceSync {
	fn drop(&mut self) {
		if let Some(f) = self.free {
			f(self.this_arg);
		}
	}
}
