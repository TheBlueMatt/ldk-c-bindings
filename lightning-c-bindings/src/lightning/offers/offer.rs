// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and encoding for `offer` messages.
//!
//! An [`Offer`] represents an \"offer to be paid.\" It is typically constructed by a merchant and
//! published as a QR code to be scanned by a customer. The customer uses the offer to request an
//! invoice from the merchant to be paid.
//!
//! # Example
//!
//! ```
//! extern crate bitcoin;
//! extern crate core;
//! extern crate lightning;
//!
//! use core::convert::TryFrom;
//! use core::num::NonZeroU64;
//! use core::time::Duration;
//!
//! use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
//! use lightning::offers::offer::{Offer, OfferBuilder, Quantity};
//! use lightning::offers::parse::Bolt12ParseError;
//! use lightning::util::ser::{Readable, Writeable};
//!
//! # use lightning::blinded_path::message::BlindedMessagePath;
//! # #[cfg(feature = \"std\")]
//! # use std::time::SystemTime;
//! #
//! # fn create_blinded_path() -> BlindedMessagePath { unimplemented!() }
//! # fn create_another_blinded_path() -> BlindedMessagePath { unimplemented!() }
//! #
//! # #[cfg(feature = \"std\")]
//! # fn build() -> Result<(), Bolt12ParseError> {
//! let secp_ctx = Secp256k1::new();
//! let keys = Keypair::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32]).unwrap());
//! let pubkey = PublicKey::from(keys);
//!
//! let expiration = SystemTime::now() + Duration::from_secs(24 * 60 * 60);
//! let offer = OfferBuilder::new(pubkey)
//!     .description(\"coffee, large\".to_string())
//!     .amount_msats(20_000)
//!     .supported_quantity(Quantity::Unbounded)
//!     .absolute_expiry(expiration.duration_since(SystemTime::UNIX_EPOCH).unwrap())
//!     .issuer(\"Foo Bar\".to_string())
//!     .path(create_blinded_path())
//!     .path(create_another_blinded_path())
//!     .build()?;
//!
//! // Encode as a bech32 string for use in a QR code.
//! let encoded_offer = offer.to_string();
//!
//! // Parse from a bech32 string after scanning from a QR code.
//! let offer = encoded_offer.parse::<Offer>()?;
//!
//! // Encode offer as raw bytes.
//! let mut bytes = Vec::new();
//! offer.write(&mut bytes).unwrap();
//!
//! // Decode raw bytes into an offer.
//! let offer = Offer::try_from(bytes)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Note
//!
//! If constructing an [`Offer`] for use with a [`ChannelManager`], use
//! [`ChannelManager::create_offer_builder`] instead of [`OfferBuilder::new`].
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
//! [`ChannelManager::create_offer_builder`]: crate::ln::channelmanager::ChannelManager::create_offer_builder

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};


use lightning::offers::offer::OfferId as nativeOfferIdImport;
pub(crate) type nativeOfferId = nativeOfferIdImport;

/// An identifier for an [`Offer`] built using [`DerivedMetadata`].
#[must_use]
#[repr(C)]
pub struct OfferId {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeOfferId,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for OfferId {
	type Target = nativeOfferId;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for OfferId { }
unsafe impl core::marker::Sync for OfferId { }
impl Drop for OfferId {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeOfferId>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the OfferId, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn OfferId_free(this_obj: OfferId) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn OfferId_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeOfferId) };
}
#[allow(unused)]
impl OfferId {
	pub(crate) fn get_native_ref(&self) -> &'static nativeOfferId {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeOfferId {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeOfferId {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
#[no_mangle]
pub extern "C" fn OfferId_get_a(this_ptr: &OfferId) -> *const [u8; 32] {
	let mut inner_val = &mut OfferId::get_native_mut_ref(this_ptr).0;
	inner_val
}
#[no_mangle]
pub extern "C" fn OfferId_set_a(this_ptr: &mut OfferId, mut val: crate::c_types::ThirtyTwoBytes) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.0 = val.data;
}
/// Constructs a new OfferId given each field
#[must_use]
#[no_mangle]
pub extern "C" fn OfferId_new(mut a_arg: crate::c_types::ThirtyTwoBytes) -> OfferId {
	OfferId { inner: ObjOps::heap_alloc(lightning::offers::offer::OfferId (
		a_arg.data,
	)), is_owned: true }
}
impl Clone for OfferId {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeOfferId>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn OfferId_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeOfferId) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the OfferId
pub extern "C" fn OfferId_clone(orig: &OfferId) -> OfferId {
	Clone::clone(orig)
}
/// Checks if two OfferIds contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn OfferId_eq(a: &OfferId, b: &OfferId) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
#[no_mangle]
/// Serialize the OfferId object into a byte array which can be read by OfferId_read
pub extern "C" fn OfferId_write(obj: &crate::lightning::offers::offer::OfferId) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn OfferId_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::offers::offer::nativeOfferId) })
}
#[no_mangle]
/// Read a OfferId from a byte array, created by OfferId_write
pub extern "C" fn OfferId_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_OfferIdDecodeErrorZ {
	let res: Result<lightning::offers::offer::OfferId, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::offer::OfferId { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}

use lightning::offers::offer::OfferWithExplicitMetadataBuilder as nativeOfferWithExplicitMetadataBuilderImport;
pub(crate) type nativeOfferWithExplicitMetadataBuilder = nativeOfferWithExplicitMetadataBuilderImport<'static, >;

/// Builds an [`Offer`] for the \"offer to be paid\" flow.
///
/// See [module-level documentation] for usage.
///
/// [module-level documentation]: self
#[must_use]
#[repr(C)]
pub struct OfferWithExplicitMetadataBuilder {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeOfferWithExplicitMetadataBuilder,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for OfferWithExplicitMetadataBuilder {
	type Target = nativeOfferWithExplicitMetadataBuilder;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for OfferWithExplicitMetadataBuilder { }
unsafe impl core::marker::Sync for OfferWithExplicitMetadataBuilder { }
impl Drop for OfferWithExplicitMetadataBuilder {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeOfferWithExplicitMetadataBuilder>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the OfferWithExplicitMetadataBuilder, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_free(this_obj: OfferWithExplicitMetadataBuilder) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn OfferWithExplicitMetadataBuilder_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeOfferWithExplicitMetadataBuilder) };
}
#[allow(unused)]
impl OfferWithExplicitMetadataBuilder {
	pub(crate) fn get_native_ref(&self) -> &'static nativeOfferWithExplicitMetadataBuilder {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeOfferWithExplicitMetadataBuilder {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeOfferWithExplicitMetadataBuilder {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for OfferWithExplicitMetadataBuilder {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeOfferWithExplicitMetadataBuilder>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn OfferWithExplicitMetadataBuilder_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeOfferWithExplicitMetadataBuilder) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the OfferWithExplicitMetadataBuilder
pub extern "C" fn OfferWithExplicitMetadataBuilder_clone(orig: &OfferWithExplicitMetadataBuilder) -> OfferWithExplicitMetadataBuilder {
	Clone::clone(orig)
}

use lightning::offers::offer::OfferWithDerivedMetadataBuilder as nativeOfferWithDerivedMetadataBuilderImport;
pub(crate) type nativeOfferWithDerivedMetadataBuilder = nativeOfferWithDerivedMetadataBuilderImport<'static, >;

/// Builds an [`Offer`] for the \"offer to be paid\" flow.
///
/// See [module-level documentation] for usage.
///
/// [module-level documentation]: self
#[must_use]
#[repr(C)]
pub struct OfferWithDerivedMetadataBuilder {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeOfferWithDerivedMetadataBuilder,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for OfferWithDerivedMetadataBuilder {
	type Target = nativeOfferWithDerivedMetadataBuilder;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for OfferWithDerivedMetadataBuilder { }
unsafe impl core::marker::Sync for OfferWithDerivedMetadataBuilder { }
impl Drop for OfferWithDerivedMetadataBuilder {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeOfferWithDerivedMetadataBuilder>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the OfferWithDerivedMetadataBuilder, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_free(this_obj: OfferWithDerivedMetadataBuilder) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn OfferWithDerivedMetadataBuilder_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeOfferWithDerivedMetadataBuilder) };
}
#[allow(unused)]
impl OfferWithDerivedMetadataBuilder {
	pub(crate) fn get_native_ref(&self) -> &'static nativeOfferWithDerivedMetadataBuilder {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeOfferWithDerivedMetadataBuilder {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeOfferWithDerivedMetadataBuilder {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for OfferWithDerivedMetadataBuilder {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeOfferWithDerivedMetadataBuilder>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn OfferWithDerivedMetadataBuilder_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeOfferWithDerivedMetadataBuilder) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the OfferWithDerivedMetadataBuilder
pub extern "C" fn OfferWithDerivedMetadataBuilder_clone(orig: &OfferWithDerivedMetadataBuilder) -> OfferWithDerivedMetadataBuilder {
	Clone::clone(orig)
}
/// Creates a new builder for an offer using the `signing_pubkey` for signing invoices. The
/// associated secret key must be remembered while the offer is valid.
///
/// Use a different pubkey per offer to avoid correlating offers.
///
/// # Note
///
/// If constructing an [`Offer`] for use with a [`ChannelManager`], use
/// [`ChannelManager::create_offer_builder`] instead of [`OfferBuilder::new`].
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
/// [`ChannelManager::create_offer_builder`]: crate::ln::channelmanager::ChannelManager::create_offer_builder
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_new(mut signing_pubkey: crate::c_types::PublicKey) -> crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder {
	let mut ret = lightning::offers::offer::OfferWithExplicitMetadataBuilder::new(signing_pubkey.into_rust());
	crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Sets the [`Offer::metadata`] to the given bytes.
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_metadata(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut metadata: crate::c_types::derived::CVec_u8Z) -> crate::c_types::derived::CResult_NoneBolt12SemanticErrorZ {
	let mut local_metadata = Vec::new(); for mut item in metadata.into_rust().drain(..) { local_metadata.push( { item }); };
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.metadata(local_metadata);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { () /*o*/ }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::offers::parse::Bolt12SemanticError::native_into(e) }).into() };
	local_ret
}

/// Adds the chain hash of the given [`Network`] to [`Offer::chains`]. If not called,
/// the chain hash of [`Network::Bitcoin`] is assumed to be the only one supported.
///
/// See [`Offer::chains`] on how this relates to the payment currency.
///
/// Successive calls to this method will add another chain hash.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_chain(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut network: crate::bitcoin::network::Network) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.chain(network.into_bitcoin());
	() /*ret*/
}

/// Sets the [`Offer::amount`] as an [`Amount::Bitcoin`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_amount_msats(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut amount_msats: u64) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.amount_msats(amount_msats);
	() /*ret*/
}

/// Sets the [`Offer::absolute_expiry`] as seconds since the Unix epoch.
///Any expiry that has already passed is valid and can be checked for using [`Offer::is_expired`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_absolute_expiry(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut absolute_expiry: u64) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.absolute_expiry(core::time::Duration::from_secs(absolute_expiry));
	() /*ret*/
}

/// Sets the [`Offer::description`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_description(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut description: crate::c_types::Str) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.description(description.into_string());
	() /*ret*/
}

/// Sets the [`Offer::issuer`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_issuer(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut issuer: crate::c_types::Str) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.issuer(issuer.into_string());
	() /*ret*/
}

/// Adds a blinded path to [`Offer::paths`]. Must include at least one path if only connected by
/// private channels or if [`Offer::issuer_signing_pubkey`] is not a public node id.
///
/// Successive calls to this method will add another blinded path. Caller is responsible for not
/// adding duplicate paths.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_path(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut path: crate::lightning::blinded_path::message::BlindedMessagePath) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.path(*unsafe { Box::from_raw(path.take_inner()) });
	() /*ret*/
}

/// Sets the quantity of items for [`Offer::supported_quantity`]. If not called, defaults to
/// [`Quantity::One`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_supported_quantity(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder, mut quantity: crate::lightning::offers::offer::Quantity) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.supported_quantity(quantity.into_native());
	() /*ret*/
}

/// Builds an [`Offer`] from the builder's settings.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithExplicitMetadataBuilder_build(this_arg: &mut crate::lightning::offers::offer::OfferWithExplicitMetadataBuilder) -> crate::c_types::derived::CResult_OfferBolt12SemanticErrorZ {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithExplicitMetadataBuilder)) }.build();
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::offer::Offer { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::offers::parse::Bolt12SemanticError::native_into(e) }).into() };
	local_ret
}

/// Similar to [`OfferBuilder::new`] except, if [`OfferBuilder::path`] is called, the signing
/// pubkey is derived from the given [`ExpandedKey`] and [`Nonce`]. This provides recipient
/// privacy by using a different signing pubkey for each offer. Otherwise, the provided
/// `node_id` is used for [`Offer::issuer_signing_pubkey`].
///
/// Also, sets the metadata when [`OfferBuilder::build`] is called such that it can be used by
/// [`InvoiceRequest::verify_using_metadata`] to determine if the request was produced for the
/// offer given an [`ExpandedKey`]. However, if [`OfferBuilder::path`] is called, then the
/// metadata will not be set and must be included in each [`BlindedMessagePath`] instead. In this case,
/// use [`InvoiceRequest::verify_using_recipient_data`].
///
/// [`InvoiceRequest::verify_using_metadata`]: crate::offers::invoice_request::InvoiceRequest::verify_using_metadata
/// [`InvoiceRequest::verify_using_recipient_data`]: crate::offers::invoice_request::InvoiceRequest::verify_using_recipient_data
/// [`ExpandedKey`]: crate::ln::inbound_payment::ExpandedKey
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_deriving_signing_pubkey(mut node_id: crate::c_types::PublicKey, expanded_key: &crate::lightning::ln::inbound_payment::ExpandedKey, mut nonce: crate::lightning::offers::nonce::Nonce) -> crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder {
	let mut ret = lightning::offers::offer::OfferWithDerivedMetadataBuilder::deriving_signing_pubkey(node_id.into_rust(), expanded_key.get_native_ref(), *unsafe { Box::from_raw(nonce.take_inner()) }, secp256k1::global::SECP256K1);
	crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Adds the chain hash of the given [`Network`] to [`Offer::chains`]. If not called,
/// the chain hash of [`Network::Bitcoin`] is assumed to be the only one supported.
///
/// See [`Offer::chains`] on how this relates to the payment currency.
///
/// Successive calls to this method will add another chain hash.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_chain(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder, mut network: crate::bitcoin::network::Network) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.chain(network.into_bitcoin());
	() /*ret*/
}

/// Sets the [`Offer::amount`] as an [`Amount::Bitcoin`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_amount_msats(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder, mut amount_msats: u64) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.amount_msats(amount_msats);
	() /*ret*/
}

/// Sets the [`Offer::absolute_expiry`] as seconds since the Unix epoch.
///Any expiry that has already passed is valid and can be checked for using [`Offer::is_expired`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_absolute_expiry(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder, mut absolute_expiry: u64) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.absolute_expiry(core::time::Duration::from_secs(absolute_expiry));
	() /*ret*/
}

/// Sets the [`Offer::description`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_description(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder, mut description: crate::c_types::Str) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.description(description.into_string());
	() /*ret*/
}

/// Sets the [`Offer::issuer`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_issuer(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder, mut issuer: crate::c_types::Str) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.issuer(issuer.into_string());
	() /*ret*/
}

/// Adds a blinded path to [`Offer::paths`]. Must include at least one path if only connected by
/// private channels or if [`Offer::issuer_signing_pubkey`] is not a public node id.
///
/// Successive calls to this method will add another blinded path. Caller is responsible for not
/// adding duplicate paths.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_path(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder, mut path: crate::lightning::blinded_path::message::BlindedMessagePath) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.path(*unsafe { Box::from_raw(path.take_inner()) });
	() /*ret*/
}

/// Sets the quantity of items for [`Offer::supported_quantity`]. If not called, defaults to
/// [`Quantity::One`].
///
/// Successive calls to this method will override the previous setting.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_supported_quantity(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder, mut quantity: crate::lightning::offers::offer::Quantity) {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.supported_quantity(quantity.into_native());
	() /*ret*/
}

/// Builds an [`Offer`] from the builder's settings.
#[must_use]
#[no_mangle]
pub extern "C" fn OfferWithDerivedMetadataBuilder_build(this_arg: &mut crate::lightning::offers::offer::OfferWithDerivedMetadataBuilder) -> crate::c_types::derived::CResult_OfferBolt12SemanticErrorZ {
	let mut ret = unsafe { &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::lightning::offers::offer::nativeOfferWithDerivedMetadataBuilder)) }.build();
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::offer::Offer { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::offers::parse::Bolt12SemanticError::native_into(e) }).into() };
	local_ret
}


use lightning::offers::offer::OfferFromHrn as nativeOfferFromHrnImport;
pub(crate) type nativeOfferFromHrn = nativeOfferFromHrnImport;

/// An [`Offer`] which was fetched from a human readable name, ie through BIP 353.
#[must_use]
#[repr(C)]
pub struct OfferFromHrn {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeOfferFromHrn,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for OfferFromHrn {
	type Target = nativeOfferFromHrn;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for OfferFromHrn { }
unsafe impl core::marker::Sync for OfferFromHrn { }
impl Drop for OfferFromHrn {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeOfferFromHrn>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the OfferFromHrn, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn OfferFromHrn_free(this_obj: OfferFromHrn) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn OfferFromHrn_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeOfferFromHrn) };
}
#[allow(unused)]
impl OfferFromHrn {
	pub(crate) fn get_native_ref(&self) -> &'static nativeOfferFromHrn {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeOfferFromHrn {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeOfferFromHrn {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// The offer itself.
///
/// When you resolve this into an [`InvoiceRequestBuilder`] you *must* call
/// [`InvoiceRequestBuilder::sourced_from_human_readable_name`].
///
/// If you call [`Self::request_invoice`] rather than [`Offer::request_invoice`] this will be
/// handled for you.
#[no_mangle]
pub extern "C" fn OfferFromHrn_get_offer(this_ptr: &OfferFromHrn) -> crate::lightning::offers::offer::Offer {
	let mut inner_val = &mut OfferFromHrn::get_native_mut_ref(this_ptr).offer;
	crate::lightning::offers::offer::Offer { inner: unsafe { ObjOps::nonnull_ptr_to_inner((inner_val as *const lightning::offers::offer::Offer<>) as *mut _) }, is_owned: false }
}
/// The offer itself.
///
/// When you resolve this into an [`InvoiceRequestBuilder`] you *must* call
/// [`InvoiceRequestBuilder::sourced_from_human_readable_name`].
///
/// If you call [`Self::request_invoice`] rather than [`Offer::request_invoice`] this will be
/// handled for you.
#[no_mangle]
pub extern "C" fn OfferFromHrn_set_offer(this_ptr: &mut OfferFromHrn, mut val: crate::lightning::offers::offer::Offer) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.offer = *unsafe { Box::from_raw(val.take_inner()) };
}
/// The human readable name which was resolved to fetch the [`Self::offer`].
#[no_mangle]
pub extern "C" fn OfferFromHrn_get_hrn(this_ptr: &OfferFromHrn) -> crate::lightning::onion_message::dns_resolution::HumanReadableName {
	let mut inner_val = &mut OfferFromHrn::get_native_mut_ref(this_ptr).hrn;
	crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: unsafe { ObjOps::nonnull_ptr_to_inner((inner_val as *const lightning::onion_message::dns_resolution::HumanReadableName<>) as *mut _) }, is_owned: false }
}
/// The human readable name which was resolved to fetch the [`Self::offer`].
#[no_mangle]
pub extern "C" fn OfferFromHrn_set_hrn(this_ptr: &mut OfferFromHrn, mut val: crate::lightning::onion_message::dns_resolution::HumanReadableName) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.hrn = *unsafe { Box::from_raw(val.take_inner()) };
}
/// Constructs a new OfferFromHrn given each field
#[must_use]
#[no_mangle]
pub extern "C" fn OfferFromHrn_new(mut offer_arg: crate::lightning::offers::offer::Offer, mut hrn_arg: crate::lightning::onion_message::dns_resolution::HumanReadableName) -> OfferFromHrn {
	OfferFromHrn { inner: ObjOps::heap_alloc(nativeOfferFromHrn {
		offer: *unsafe { Box::from_raw(offer_arg.take_inner()) },
		hrn: *unsafe { Box::from_raw(hrn_arg.take_inner()) },
	}), is_owned: true }
}

use lightning::offers::offer::Offer as nativeOfferImport;
pub(crate) type nativeOffer = nativeOfferImport;

/// An `Offer` is a potentially long-lived proposal for payment of a good or service.
///
/// An offer is a precursor to an [`InvoiceRequest`]. A merchant publishes an offer from which a
/// customer may request an [`Bolt12Invoice`] for a specific quantity and using an amount sufficient
/// to cover that quantity (i.e., at least `quantity * amount`). See [`Offer::amount`].
///
/// Offers may be denominated in currency other than bitcoin but are ultimately paid using the
/// latter.
///
/// Through the use of [`BlindedMessagePath`]s, offers provide recipient privacy.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
#[must_use]
#[repr(C)]
pub struct Offer {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeOffer,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for Offer {
	type Target = nativeOffer;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for Offer { }
unsafe impl core::marker::Sync for Offer { }
impl Drop for Offer {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeOffer>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the Offer, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn Offer_free(this_obj: Offer) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Offer_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeOffer) };
}
#[allow(unused)]
impl Offer {
	pub(crate) fn get_native_ref(&self) -> &'static nativeOffer {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeOffer {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeOffer {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for Offer {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeOffer>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Offer_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeOffer) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the Offer
pub extern "C" fn Offer_clone(orig: &Offer) -> Offer {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a Offer object
pub extern "C" fn Offer_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::offer::Offer }).into()}
/// The chains that may be used when paying a requested invoice (e.g., bitcoin mainnet).
/// Payments must be denominated in units of the minimal lightning-payable unit (e.g., msats)
/// for the selected chain.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_chains(this_arg: &crate::lightning::offers::offer::Offer) -> crate::c_types::derived::CVec_ThirtyTwoBytesZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.chains();
	let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { crate::c_types::ThirtyTwoBytes { data: *item.as_ref() } }); };
	local_ret.into()
}

/// Opaque bytes set by the originator. Useful for authentication and validating fields since it
/// is reflected in `invoice_request` messages along with all the other fields from the `offer`.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_metadata(this_arg: &crate::lightning::offers::offer::Offer) -> crate::c_types::derived::COption_CVec_u8ZZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.metadata();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_CVec_u8ZZ::None } else { crate::c_types::derived::COption_CVec_u8ZZ::Some(/* WARNING: CLONING CONVERSION HERE! &Option<Enum> is otherwise un-expressable. */ { let mut local_ret_0 = Vec::new(); for mut item in (*ret.as_ref().unwrap()).clone().drain(..) { local_ret_0.push( { item }); }; local_ret_0.into() }) };
	local_ret
}

/// The minimum amount required for a successful payment of a single item.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_amount(this_arg: &crate::lightning::offers::offer::Offer) -> crate::c_types::derived::COption_AmountZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.amount();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_AmountZ::None } else { crate::c_types::derived::COption_AmountZ::Some( { crate::lightning::offers::offer::Amount::native_into(ret.unwrap()) }) };
	local_ret
}

/// A complete description of the purpose of the payment. Intended to be displayed to the user
/// but with the caveat that it has not been verified in any way.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_description(this_arg: &crate::lightning::offers::offer::Offer) -> crate::lightning_types::string::PrintableString {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.description();
	let mut local_ret = crate::lightning_types::string::PrintableString { inner: if ret.is_none() { core::ptr::null_mut() } else {  { ObjOps::heap_alloc((ret.unwrap())) } }, is_owned: true };
	local_ret
}

/// Features pertaining to the offer.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_offer_features(this_arg: &crate::lightning::offers::offer::Offer) -> crate::lightning_types::features::OfferFeatures {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.offer_features();
	crate::lightning_types::features::OfferFeatures { inner: unsafe { ObjOps::nonnull_ptr_to_inner((ret as *const lightning_types::features::OfferFeatures<>) as *mut _) }, is_owned: false }
}

/// Duration since the Unix epoch when an invoice should no longer be requested.
///
/// If `None`, the offer does not expire.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_absolute_expiry(this_arg: &crate::lightning::offers::offer::Offer) -> crate::c_types::derived::COption_u64Z {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.absolute_expiry();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_u64Z::None } else { crate::c_types::derived::COption_u64Z::Some( { ret.unwrap().as_secs() }) };
	local_ret
}

/// The issuer of the offer, possibly beginning with `user@domain` or `domain`. Intended to be
/// displayed to the user but with the caveat that it has not been verified in any way.
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_issuer(this_arg: &crate::lightning::offers::offer::Offer) -> crate::lightning_types::string::PrintableString {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.issuer();
	let mut local_ret = crate::lightning_types::string::PrintableString { inner: if ret.is_none() { core::ptr::null_mut() } else {  { ObjOps::heap_alloc((ret.unwrap())) } }, is_owned: true };
	local_ret
}

/// Paths to the recipient originating from publicly reachable nodes. Blinded paths provide
/// recipient privacy by obfuscating its node id.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_paths(this_arg: &crate::lightning::offers::offer::Offer) -> crate::c_types::derived::CVec_BlindedMessagePathZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.paths();
	let mut local_ret_clone = Vec::new(); local_ret_clone.extend_from_slice(ret); let mut ret = local_ret_clone; let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { crate::lightning::blinded_path::message::BlindedMessagePath { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
	local_ret.into()
}

/// The quantity of items supported.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_supported_quantity(this_arg: &crate::lightning::offers::offer::Offer) -> crate::lightning::offers::offer::Quantity {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.supported_quantity();
	crate::lightning::offers::offer::Quantity::native_into(ret)
}

/// The public key corresponding to the key used by the recipient to sign invoices.
/// - If [`Offer::paths`] is empty, MUST be `Some` and contain the recipient's node id for
///   sending an [`InvoiceRequest`].
/// - If [`Offer::paths`] is not empty, MAY be `Some` and contain a transient id.
/// - If `None`, the signing pubkey will be the final blinded node id from the
///   [`BlindedMessagePath`] in [`Offer::paths`] used to send the [`InvoiceRequest`].
///
/// See also [`Bolt12Invoice::signing_pubkey`].
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Bolt12Invoice::signing_pubkey`]: crate::offers::invoice::Bolt12Invoice::signing_pubkey
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_issuer_signing_pubkey(this_arg: &crate::lightning::offers::offer::Offer) -> crate::c_types::PublicKey {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.issuer_signing_pubkey();
	let mut local_ret = if ret.is_none() { crate::c_types::PublicKey::null() } else {  { crate::c_types::PublicKey::from_rust(&(ret.unwrap())) } };
	local_ret
}

/// Returns the id of the offer.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_id(this_arg: &crate::lightning::offers::offer::Offer) -> crate::lightning::offers::offer::OfferId {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.id();
	crate::lightning::offers::offer::OfferId { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Returns whether the given chain is supported by the offer.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_supports_chain(this_arg: &crate::lightning::offers::offer::Offer, mut chain: crate::c_types::ThirtyTwoBytes) -> bool {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.supports_chain(::bitcoin::constants::ChainHash::from(&chain.data));
	ret
}

/// Whether the offer has expired.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_is_expired(this_arg: &crate::lightning::offers::offer::Offer) -> bool {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.is_expired();
	ret
}

/// Whether the offer has expired given the duration since the Unix epoch.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_is_expired_no_std(this_arg: &crate::lightning::offers::offer::Offer, mut duration_since_epoch: u64) -> bool {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.is_expired_no_std(core::time::Duration::from_secs(duration_since_epoch));
	ret
}

/// Returns whether the given quantity is valid for the offer.
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_is_valid_quantity(this_arg: &crate::lightning::offers::offer::Offer, mut quantity: u64) -> bool {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.is_valid_quantity(quantity);
	ret
}

/// Returns whether a quantity is expected in an [`InvoiceRequest`] for the offer.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_expects_quantity(this_arg: &crate::lightning::offers::offer::Offer) -> bool {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.expects_quantity();
	ret
}

/// Creates an [`InvoiceRequestBuilder`] for the offer, which
/// - derives the [`InvoiceRequest::payer_signing_pubkey`] such that a different key can be used
///   for each request in order to protect the sender's privacy,
/// - sets [`InvoiceRequest::payer_metadata`] when [`InvoiceRequestBuilder::build_and_sign`] is
///   called such that it can be used by [`Bolt12Invoice::verify_using_metadata`] to determine
///   if the invoice was requested using a base [`ExpandedKey`] from which the payer id was
///   derived, and
/// - includes the [`PaymentId`] encrypted in [`InvoiceRequest::payer_metadata`] so that it can
///   be used when sending the payment for the requested invoice.
///
/// Errors if the offer contains unknown required features.
///
/// [`InvoiceRequest::payer_signing_pubkey`]: crate::offers::invoice_request::InvoiceRequest::payer_signing_pubkey
/// [`InvoiceRequest::payer_metadata`]: crate::offers::invoice_request::InvoiceRequest::payer_metadata
/// [`Bolt12Invoice::verify_using_metadata`]: crate::offers::invoice::Bolt12Invoice::verify_using_metadata
/// [`ExpandedKey`]: crate::ln::inbound_payment::ExpandedKey
#[must_use]
#[no_mangle]
pub extern "C" fn Offer_request_invoice(this_arg: &crate::lightning::offers::offer::Offer, expanded_key: &crate::lightning::ln::inbound_payment::ExpandedKey, mut nonce: crate::lightning::offers::nonce::Nonce, mut payment_id: crate::c_types::ThirtyTwoBytes) -> crate::c_types::derived::CResult_InvoiceRequestWithDerivedPayerSigningPubkeyBuilderBolt12SemanticErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.request_invoice(expanded_key.get_native_ref(), *unsafe { Box::from_raw(nonce.take_inner()) }, secp256k1::global::SECP256K1, ::lightning::ln::channelmanager::PaymentId(payment_id.data));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::invoice_request::InvoiceRequestWithDerivedPayerSigningPubkeyBuilder { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::offers::parse::Bolt12SemanticError::native_into(e) }).into() };
	local_ret
}

/// Creates an [`InvoiceRequestBuilder`] for the offer, which
/// - derives the [`InvoiceRequest::payer_signing_pubkey`] such that a different key can be used
///   for each request in order to protect the sender's privacy,
/// - sets [`InvoiceRequest::payer_metadata`] when [`InvoiceRequestBuilder::build_and_sign`] is
///   called such that it can be used by [`Bolt12Invoice::verify_using_metadata`] to determine
///   if the invoice was requested using a base [`ExpandedKey`] from which the payer id was
///   derived, and
/// - includes the [`PaymentId`] encrypted in [`InvoiceRequest::payer_metadata`] so that it can
///   be used when sending the payment for the requested invoice.
///
/// Errors if the offer contains unknown required features.
///
/// [`InvoiceRequest::payer_signing_pubkey`]: crate::offers::invoice_request::InvoiceRequest::payer_signing_pubkey
/// [`InvoiceRequest::payer_metadata`]: crate::offers::invoice_request::InvoiceRequest::payer_metadata
/// [`Bolt12Invoice::verify_using_metadata`]: crate::offers::invoice::Bolt12Invoice::verify_using_metadata
/// [`ExpandedKey`]: crate::ln::inbound_payment::ExpandedKey
#[must_use]
#[no_mangle]
pub extern "C" fn OfferFromHrn_request_invoice(this_arg: &crate::lightning::offers::offer::OfferFromHrn, expanded_key: &crate::lightning::ln::inbound_payment::ExpandedKey, mut nonce: crate::lightning::offers::nonce::Nonce, mut payment_id: crate::c_types::ThirtyTwoBytes) -> crate::c_types::derived::CResult_InvoiceRequestWithDerivedPayerSigningPubkeyBuilderBolt12SemanticErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.request_invoice(expanded_key.get_native_ref(), *unsafe { Box::from_raw(nonce.take_inner()) }, secp256k1::global::SECP256K1, ::lightning::ln::channelmanager::PaymentId(payment_id.data));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::invoice_request::InvoiceRequestWithDerivedPayerSigningPubkeyBuilder { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::offers::parse::Bolt12SemanticError::native_into(e) }).into() };
	local_ret
}

/// Generates a non-cryptographic 64-bit hash of the Offer.
#[no_mangle]
pub extern "C" fn Offer_hash(o: &Offer) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
#[no_mangle]
/// Read a Offer from a byte array, created by Offer_write
pub extern "C" fn Offer_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_OfferDecodeErrorZ {
	let res: Result<lightning::offers::offer::Offer, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::offer::Offer { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
#[no_mangle]
/// Serialize the Offer object into a byte array which can be read by Offer_read
pub extern "C" fn Offer_write(obj: &crate::lightning::offers::offer::Offer) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn Offer_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::offers::offer::nativeOffer) })
}
/// The minimum amount required for an item in an [`Offer`], denominated in either bitcoin or
/// another currency.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum Amount {
	/// An amount of bitcoin.
	Bitcoin {
		/// The amount in millisatoshi.
		amount_msats: u64,
	},
	/// An amount of currency specified using ISO 4217.
	Currency {
		/// The currency that the amount is denominated in.
		iso4217_code: crate::lightning::offers::offer::CurrencyCode,
		/// The amount in the currency unit adjusted by the ISO 4217 exponent (e.g., USD cents).
		amount: u64,
	},
}
use lightning::offers::offer::Amount as AmountImport;
pub(crate) type nativeAmount = AmountImport;

impl Amount {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeAmount {
		match self {
			Amount::Bitcoin {ref amount_msats, } => {
				let mut amount_msats_nonref = Clone::clone(amount_msats);
				nativeAmount::Bitcoin {
					amount_msats: amount_msats_nonref,
				}
			},
			Amount::Currency {ref iso4217_code, ref amount, } => {
				let mut iso4217_code_nonref = Clone::clone(iso4217_code);
				let mut amount_nonref = Clone::clone(amount);
				nativeAmount::Currency {
					iso4217_code: *unsafe { Box::from_raw(iso4217_code_nonref.take_inner()) },
					amount: amount_nonref,
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeAmount {
		match self {
			Amount::Bitcoin {mut amount_msats, } => {
				nativeAmount::Bitcoin {
					amount_msats: amount_msats,
				}
			},
			Amount::Currency {mut iso4217_code, mut amount, } => {
				nativeAmount::Currency {
					iso4217_code: *unsafe { Box::from_raw(iso4217_code.take_inner()) },
					amount: amount,
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &AmountImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeAmount) };
		match native {
			nativeAmount::Bitcoin {ref amount_msats, } => {
				let mut amount_msats_nonref = Clone::clone(amount_msats);
				Amount::Bitcoin {
					amount_msats: amount_msats_nonref,
				}
			},
			nativeAmount::Currency {ref iso4217_code, ref amount, } => {
				let mut iso4217_code_nonref = Clone::clone(iso4217_code);
				let mut amount_nonref = Clone::clone(amount);
				Amount::Currency {
					iso4217_code: crate::lightning::offers::offer::CurrencyCode { inner: ObjOps::heap_alloc(iso4217_code_nonref), is_owned: true },
					amount: amount_nonref,
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeAmount) -> Self {
		match native {
			nativeAmount::Bitcoin {mut amount_msats, } => {
				Amount::Bitcoin {
					amount_msats: amount_msats,
				}
			},
			nativeAmount::Currency {mut iso4217_code, mut amount, } => {
				Amount::Currency {
					iso4217_code: crate::lightning::offers::offer::CurrencyCode { inner: ObjOps::heap_alloc(iso4217_code), is_owned: true },
					amount: amount,
				}
			},
		}
	}
}
/// Frees any resources used by the Amount
#[no_mangle]
pub extern "C" fn Amount_free(this_ptr: Amount) { }
/// Creates a copy of the Amount
#[no_mangle]
pub extern "C" fn Amount_clone(orig: &Amount) -> Amount {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Amount_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const Amount)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Amount_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut Amount) };
}
#[no_mangle]
/// Utility method to constructs a new Bitcoin-variant Amount
pub extern "C" fn Amount_bitcoin(amount_msats: u64) -> Amount {
	Amount::Bitcoin {
		amount_msats,
	}
}
#[no_mangle]
/// Utility method to constructs a new Currency-variant Amount
pub extern "C" fn Amount_currency(iso4217_code: crate::lightning::offers::offer::CurrencyCode, amount: u64) -> Amount {
	Amount::Currency {
		iso4217_code,
		amount,
	}
}
/// Get a string which allows debug introspection of a Amount object
pub extern "C" fn Amount_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::offer::Amount }).into()}

use lightning::offers::offer::CurrencyCode as nativeCurrencyCodeImport;
pub(crate) type nativeCurrencyCode = nativeCurrencyCodeImport;

/// An ISO 4217 three-letter currency code (e.g., USD).
///
/// Currency codes must be exactly 3 ASCII uppercase letters.
#[must_use]
#[repr(C)]
pub struct CurrencyCode {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeCurrencyCode,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for CurrencyCode {
	type Target = nativeCurrencyCode;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for CurrencyCode { }
unsafe impl core::marker::Sync for CurrencyCode { }
impl Drop for CurrencyCode {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeCurrencyCode>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the CurrencyCode, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn CurrencyCode_free(this_obj: CurrencyCode) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn CurrencyCode_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeCurrencyCode) };
}
#[allow(unused)]
impl CurrencyCode {
	pub(crate) fn get_native_ref(&self) -> &'static nativeCurrencyCode {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeCurrencyCode {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeCurrencyCode {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
impl Clone for CurrencyCode {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeCurrencyCode>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn CurrencyCode_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeCurrencyCode) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the CurrencyCode
pub extern "C" fn CurrencyCode_clone(orig: &CurrencyCode) -> CurrencyCode {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a CurrencyCode object
pub extern "C" fn CurrencyCode_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::offer::CurrencyCode }).into()}
/// Checks if two CurrencyCodes contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn CurrencyCode_eq(a: &CurrencyCode, b: &CurrencyCode) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// Generates a non-cryptographic 64-bit hash of the CurrencyCode.
#[no_mangle]
pub extern "C" fn CurrencyCode_hash(o: &CurrencyCode) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Creates a new `CurrencyCode` from a 3-byte array.
///
/// Returns an error if the bytes are not valid UTF-8 or not all ASCII uppercase.
#[must_use]
#[no_mangle]
pub extern "C" fn CurrencyCode_new(mut code: crate::c_types::ThreeBytes) -> crate::c_types::derived::CResult_CurrencyCodeCurrencyCodeErrorZ {
	let mut ret = lightning::offers::offer::CurrencyCode::new(code.data);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::offers::offer::CurrencyCode { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::offers::offer::CurrencyCodeError { inner: ObjOps::heap_alloc(e), is_owned: true } }).into() };
	local_ret
}

/// Returns the currency code as a byte array.
#[must_use]
#[no_mangle]
pub extern "C" fn CurrencyCode_as_bytes(this_arg: &crate::lightning::offers::offer::CurrencyCode) -> *const [u8; 3] {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.as_bytes();
	ret
}

/// Returns the currency code as a string slice.
#[must_use]
#[no_mangle]
pub extern "C" fn CurrencyCode_as_str(this_arg: &crate::lightning::offers::offer::CurrencyCode) -> crate::c_types::Str {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.as_str();
	ret.into()
}

#[no_mangle]
/// Read a CurrencyCode object from a string
pub extern "C" fn CurrencyCode_from_str(s: crate::c_types::Str) -> crate::c_types::derived::CResult_CurrencyCodeCurrencyCodeErrorZ {
	match lightning::offers::offer::CurrencyCode::from_str(s.into_str()) {
		Ok(r) => {
			crate::c_types::CResultTempl::ok(
				crate::lightning::offers::offer::CurrencyCode { inner: ObjOps::heap_alloc(r), is_owned: true }
			)
		},
		Err(e) => {
			crate::c_types::CResultTempl::err(
				crate::lightning::offers::offer::CurrencyCodeError { inner: ObjOps::heap_alloc(e), is_owned: true }
			)
		},
	}.into()
}
#[no_mangle]
/// Get the string representation of a CurrencyCode object
pub extern "C" fn CurrencyCode_to_str(o: &crate::lightning::offers::offer::CurrencyCode) -> Str {
	alloc::format!("{}", o.get_native_ref()).into()
}
/// Quantity of items supported by an [`Offer`].
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum Quantity {
	/// Up to a specific number of items (inclusive). Use when more than one item can be requested
	/// but is limited (e.g., because of per customer or inventory limits).
	///
	/// May be used with `NonZeroU64::new(1)` but prefer to use [`Quantity::One`] if only one item
	/// is supported.
	Bounded(
		u64),
	/// One or more items. Use when more than one item can be requested without any limit.
	Unbounded,
	/// Only one item. Use when only a single item can be requested.
	One,
}
use lightning::offers::offer::Quantity as QuantityImport;
pub(crate) type nativeQuantity = QuantityImport;

impl Quantity {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeQuantity {
		match self {
			Quantity::Bounded (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeQuantity::Bounded (
					core::num::NonZeroU64::new(a_nonref).expect("Value must be non-zero"),
				)
			},
			Quantity::Unbounded => nativeQuantity::Unbounded,
			Quantity::One => nativeQuantity::One,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeQuantity {
		match self {
			Quantity::Bounded (mut a, ) => {
				nativeQuantity::Bounded (
					core::num::NonZeroU64::new(a).expect("Value must be non-zero"),
				)
			},
			Quantity::Unbounded => nativeQuantity::Unbounded,
			Quantity::One => nativeQuantity::One,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &QuantityImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeQuantity) };
		match native {
			nativeQuantity::Bounded (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				Quantity::Bounded (
					a_nonref.into(),
				)
			},
			nativeQuantity::Unbounded => Quantity::Unbounded,
			nativeQuantity::One => Quantity::One,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeQuantity) -> Self {
		match native {
			nativeQuantity::Bounded (mut a, ) => {
				Quantity::Bounded (
					a.into(),
				)
			},
			nativeQuantity::Unbounded => Quantity::Unbounded,
			nativeQuantity::One => Quantity::One,
		}
	}
}
/// Frees any resources used by the Quantity
#[no_mangle]
pub extern "C" fn Quantity_free(this_ptr: Quantity) { }
/// Creates a copy of the Quantity
#[no_mangle]
pub extern "C" fn Quantity_clone(orig: &Quantity) -> Quantity {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Quantity_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const Quantity)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn Quantity_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut Quantity) };
}
#[no_mangle]
/// Utility method to constructs a new Bounded-variant Quantity
pub extern "C" fn Quantity_bounded(a: u64) -> Quantity {
	Quantity::Bounded(a, )
}
#[no_mangle]
/// Utility method to constructs a new Unbounded-variant Quantity
pub extern "C" fn Quantity_unbounded() -> Quantity {
	Quantity::Unbounded}
#[no_mangle]
/// Utility method to constructs a new One-variant Quantity
pub extern "C" fn Quantity_one() -> Quantity {
	Quantity::One}
/// Get a string which allows debug introspection of a Quantity object
pub extern "C" fn Quantity_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::offer::Quantity }).into()}
#[no_mangle]
/// Read a Offer object from a string
pub extern "C" fn Offer_from_str(s: crate::c_types::Str) -> crate::c_types::derived::CResult_OfferBolt12ParseErrorZ {
	match lightning::offers::offer::Offer::from_str(s.into_str()) {
		Ok(r) => {
			crate::c_types::CResultTempl::ok(
				crate::lightning::offers::offer::Offer { inner: ObjOps::heap_alloc(r), is_owned: true }
			)
		},
		Err(e) => {
			crate::c_types::CResultTempl::err(
				crate::lightning::offers::parse::Bolt12ParseError { inner: ObjOps::heap_alloc(e), is_owned: true }
			)
		},
	}.into()
}
#[no_mangle]
/// Get the string representation of a Offer object
pub extern "C" fn Offer_to_str(o: &crate::lightning::offers::offer::Offer) -> Str {
	alloc::format!("{}", o.get_native_ref()).into()
}

use lightning::offers::offer::CurrencyCodeError as nativeCurrencyCodeErrorImport;
pub(crate) type nativeCurrencyCodeError = nativeCurrencyCodeErrorImport;

/// An error indicating that a currency code is invalid.
///
/// A valid currency code must follow the ISO 4217 standard:
/// - Exactly 3 characters in length.
/// - Consist only of uppercase ASCII letters (A–Z).
#[must_use]
#[repr(C)]
pub struct CurrencyCodeError {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeCurrencyCodeError,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for CurrencyCodeError {
	type Target = nativeCurrencyCodeError;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for CurrencyCodeError { }
unsafe impl core::marker::Sync for CurrencyCodeError { }
impl Drop for CurrencyCodeError {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeCurrencyCodeError>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the CurrencyCodeError, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn CurrencyCodeError_free(this_obj: CurrencyCodeError) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn CurrencyCodeError_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeCurrencyCodeError) };
}
#[allow(unused)]
impl CurrencyCodeError {
	pub(crate) fn get_native_ref(&self) -> &'static nativeCurrencyCodeError {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeCurrencyCodeError {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeCurrencyCodeError {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Constructs a new CurrencyCodeError given each field
#[must_use]
#[no_mangle]
pub extern "C" fn CurrencyCodeError_new() -> CurrencyCodeError {
	CurrencyCodeError { inner: ObjOps::heap_alloc(lightning::offers::offer::CurrencyCodeError {}), is_owned: true }
}
impl Clone for CurrencyCodeError {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeCurrencyCodeError>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn CurrencyCodeError_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeCurrencyCodeError) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the CurrencyCodeError
pub extern "C" fn CurrencyCodeError_clone(orig: &CurrencyCodeError) -> CurrencyCodeError {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a CurrencyCodeError object
pub extern "C" fn CurrencyCodeError_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::offers::offer::CurrencyCodeError }).into()}
/// Checks if two CurrencyCodeErrors contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn CurrencyCodeError_eq(a: &CurrencyCodeError, b: &CurrencyCodeError) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
#[no_mangle]
/// Get the string representation of a CurrencyCodeError object
pub extern "C" fn CurrencyCodeError_to_str(o: &crate::lightning::offers::offer::CurrencyCodeError) -> Str {
	alloc::format!("{}", o.get_native_ref()).into()
}
