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

/// An identifier for an [`Offer`] built using [`DerivedMetadata`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq)]
pub struct OfferId {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::OfferId>,
}
impl core::fmt::Debug for OfferId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for OfferId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OfferId {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl OfferId {
	/// Constructs a new OfferId given each field
	#[uniffi::constructor]
	pub fn new(a_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::offer::OfferId(
			a_arg.0,
		)) }
	}
	/// Serialize the OfferId object into a byte array which can be read by OfferId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OfferId from a byte array, created by OfferId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::offer::OfferId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		crate::custom_types::Bytes32(*inner_val)
	}
	pub fn set_a(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().0 = val.0;
	}
	/// Creates a copy of this OfferId: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`Offer`] which was fetched from a human readable name, ie through BIP 353.
#[derive(uniffi::Object)]
pub struct OfferFromHrn {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::OfferFromHrn>,
}
#[uniffi::export]
impl OfferFromHrn {
	/// Constructs a new OfferFromHrn given each field
	#[uniffi::constructor]
	pub fn new(offer_arg: std::sync::Arc<crate::lightning::offers::offer::Offer>, hrn_arg: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::offer::OfferFromHrn {
			offer: { let inner_lock = offer_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			hrn: { let inner_lock = hrn_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// The offer itself.
	///
	/// When you resolve this into an [`InvoiceRequestBuilder`] you *must* call
	/// [`InvoiceRequestBuilder::sourced_from_human_readable_name`].
	///
	/// If you call [`Self::request_invoice`] rather than [`Offer::request_invoice`] this will be
	/// handled for you.
	///
	/// The returned value is a copy: changing it does not change this OfferFromHrn. To change this
	/// OfferFromHrn, pass the changed value to `set_offer`.
	pub fn get_offer(&self) -> std::sync::Arc<crate::lightning::offers::offer::Offer> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).offer;
		std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The offer itself.
	///
	/// When you resolve this into an [`InvoiceRequestBuilder`] you *must* call
	/// [`InvoiceRequestBuilder::sourced_from_human_readable_name`].
	///
	/// If you call [`Self::request_invoice`] rather than [`Offer::request_invoice`] this will be
	/// handled for you.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OfferFromHrn.
	pub fn set_offer(&self, val: std::sync::Arc<crate::lightning::offers::offer::Offer>) {
		self.inner.write().unwrap().offer = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The human readable name which was resolved to fetch the [`Self::offer`].
	///
	/// The returned value is a copy: changing it does not change this OfferFromHrn. To change this
	/// OfferFromHrn, pass the changed value to `set_hrn`.
	pub fn get_hrn(&self) -> std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hrn;
		std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The human readable name which was resolved to fetch the [`Self::offer`].
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OfferFromHrn.
	pub fn set_hrn(&self, val: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>) {
		self.inner.write().unwrap().hrn = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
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
	///
	/// The builder this returns in native Rust is applied immediately: each Option-al
	/// argument, when set, invokes the corresponding builder method before building.
	pub fn request_invoice(&self, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, payment_id: lightning::ln::channelmanager::PaymentId, payer_note: Option<String>, sourced_from_human_readable_name: Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>>) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard = self.inner.read().unwrap();
		let mut builder = <lightning::offers::offer::OfferFromHrn>::request_invoice(&*this_guard, &*expanded_key.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &bitcoin::secp256k1::global::SECP256K1, payment_id);
		let mut builder = match builder {
			Ok(builder) => builder,
			Err(e) => return Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		};
		if let Some(setter_val) = payer_note { builder.payer_note(setter_val); }
		if let Some(setter_val) = sourced_from_human_readable_name { builder.sourced_from_human_readable_name({ let inner_lock = setter_val.inner.read().unwrap(); Clone::clone(&*inner_lock) }); }
		let mut ret = builder.build_and_sign();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
}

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
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Offer {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::Offer>,
}
impl core::fmt::Debug for Offer {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Offer {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Offer {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Offer {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Offer {
	/// Serialize the Offer object into a byte array which can be read by Offer::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Offer from a byte array, created by Offer::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::offer::Offer as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Parse a Offer from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::offer::Offer as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// Creates a copy of this Offer: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The chains that may be used when paying a requested invoice (e.g., bitcoin mainnet).
	/// Payments must be denominated in units of the minimal lightning-payable unit (e.g., msats)
	/// for the selected chain.
	pub fn chains(&self) -> Vec<bitcoin::constants::ChainHash> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chains();
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Opaque bytes set by the originator. Useful for authentication and validating fields since it
	/// is reflected in `invoice_request` messages along with all the other fields from the `offer`.
	pub fn metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// The minimum amount required for a successful payment of a single item.
	pub fn amount(&self) -> Option<crate::lightning::offers::offer::Amount> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount();
		ret.map(|inner_ret| crate::lightning::offers::offer::Amount::from_native(&inner_ret))
	}
	/// A complete description of the purpose of the payment. Intended to be displayed to the user
	/// but with the caveat that it has not been verified in any way.
	pub fn description(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Features pertaining to the offer.
	///
	/// The returned value is a copy: changing it does not change this Offer.
	pub fn offer_features(&self) -> std::sync::Arc<crate::lightning_types::features::OfferFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_features();
		std::sync::Arc::new(crate::lightning_types::features::OfferFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Duration since the Unix epoch when an invoice should no longer be requested.
	///
	/// If `None`, the offer does not expire.
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// The issuer of the offer, possibly beginning with `user@domain` or `domain`. Intended to be
	/// displayed to the user but with the caveat that it has not been verified in any way.
	pub fn issuer(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Paths to the recipient originating from publicly reachable nodes. Blinded paths provide
	/// recipient privacy by obfuscating its node id.
	///
	/// The returned value is a copy: changing it does not change this Offer.
	pub fn paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The quantity of items supported.
	pub fn supported_quantity(&self) -> crate::lightning::offers::offer::Quantity {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		crate::lightning::offers::offer::Quantity::from_native(&ret)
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
	pub fn issuer_signing_pubkey(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer_signing_pubkey();
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns the id of the offer.
	pub fn id(&self) -> std::sync::Arc<crate::lightning::offers::offer::OfferId> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.id();
		std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: std::sync::RwLock::new(ret) })
	}
	/// Returns whether the given chain is supported by the offer.
	pub fn supports_chain(&self, chain: bitcoin::constants::ChainHash) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supports_chain(chain);
		ret
	}
	/// Whether the offer has expired.
	pub fn is_expired(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired();
		ret
	}
	/// Whether the offer has expired given the duration since the Unix epoch.
	pub fn is_expired_no_std(&self, duration_since_epoch: std::time::Duration) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired_no_std(duration_since_epoch);
		ret
	}
	/// Returns whether the given quantity is valid for the offer.
	pub fn is_valid_quantity(&self, quantity: u64) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_valid_quantity(quantity);
		ret
	}
	/// Returns whether a quantity is expected in an [`InvoiceRequest`] for the offer.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	pub fn expects_quantity(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expects_quantity();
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
	///
	/// The builder this returns in native Rust is applied immediately: each Option-al
	/// argument, when set, invokes the corresponding builder method before building.
	pub fn request_invoice(&self, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, payment_id: lightning::ln::channelmanager::PaymentId, payer_note: Option<String>, sourced_from_human_readable_name: Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>>) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard = self.inner.read().unwrap();
		let mut builder = <lightning::offers::offer::Offer>::request_invoice(&*this_guard, &*expanded_key.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &bitcoin::secp256k1::global::SECP256K1, payment_id);
		let mut builder = match builder {
			Ok(builder) => builder,
			Err(e) => return Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		};
		if let Some(setter_val) = payer_note { builder.payer_note(setter_val); }
		if let Some(setter_val) = sourced_from_human_readable_name { builder.sourced_from_human_readable_name({ let inner_lock = setter_val.inner.read().unwrap(); Clone::clone(&*inner_lock) }); }
		let mut ret = builder.build_and_sign();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Tries to convert a Bytes into a Offer (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::offer::Offer as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// The `[u8]` which this Offer can be borrowed as (the native type's
	/// `AsRef<[u8]>` implementation).
	pub fn as_bytes(&self) -> Vec<u8> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::offers::offer::Offer as core::convert::AsRef<[u8]>>::as_ref(&*this_guard);
		ret.iter().map(|inner_val| *inner_val).collect()
	}
}

/// The minimum amount required for an item in an [`Offer`], denominated in either bitcoin or
/// another currency.
#[derive(Clone, uniffi::Enum)]
pub enum Amount {
	/// An amount of bitcoin.
	Bitcoin {
		/// The amount in millisatoshi.
		amount_msats: u64,
	},
	/// An amount of currency specified using ISO 4217.
	Currency {
		/// The currency that the amount is denominated in.
		iso4217_code: std::sync::Arc<crate::lightning::offers::offer::CurrencyCode>,
		/// The amount in the currency unit adjusted by the ISO 4217 exponent (e.g., USD cents).
		amount: u64,
	},
}
impl Amount {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::offer::Amount) -> Self {
		match native {
			lightning::offers::offer::Amount::Bitcoin { amount_msats, .. } => Amount::Bitcoin {
				amount_msats: *amount_msats,
			},
			lightning::offers::offer::Amount::Currency { iso4217_code, amount, .. } => Amount::Currency {
				iso4217_code: std::sync::Arc::new(crate::lightning::offers::offer::CurrencyCode { inner: std::sync::RwLock::new(Clone::clone(iso4217_code)) }),
				amount: *amount,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Amount are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::offer::Amount {
		match self {
			Amount::Bitcoin { amount_msats, } => lightning::offers::offer::Amount::Bitcoin {
				amount_msats: amount_msats,
			},
			Amount::Currency { iso4217_code, amount, } => lightning::offers::offer::Amount::Currency {
				iso4217_code: { let inner_lock = iso4217_code.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				amount: amount,
			},
		}
	}
}

/// An ISO 4217 three-letter currency code (e.g., USD).
///
/// Currency codes must be exactly 3 ASCII uppercase letters.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct CurrencyCode {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::CurrencyCode>,
}
impl core::fmt::Debug for CurrencyCode {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for CurrencyCode {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CurrencyCode {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for CurrencyCode {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl CurrencyCode {
	/// Parse a CurrencyCode from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, std::sync::Arc<crate::lightning::offers::offer::CurrencyCodeError>> {
		match <lightning::offers::offer::CurrencyCode as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::offer::CurrencyCodeError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// Creates a copy of this CurrencyCode: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a new `CurrencyCode` from a 3-byte array.
	///
	/// Returns an error if the bytes are not valid UTF-8 or not all ASCII uppercase.
	#[uniffi::constructor]
	pub fn new(code: crate::custom_types::Bytes3) -> Result<Self, std::sync::Arc<crate::lightning::offers::offer::CurrencyCodeError>> {
		let mut ret = <lightning::offers::offer::CurrencyCode>::new(code.0);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::offer::CurrencyCodeError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// Returns the currency code as a byte array.
	pub fn as_bytes(&self) -> crate::custom_types::Bytes3 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_bytes();
		crate::custom_types::Bytes3(*ret)
	}
	/// Returns the currency code as a string slice.
	pub fn as_str(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_str();
		ret.to_owned()
	}
}

/// Quantity of items supported by an [`Offer`].
#[derive(Clone, uniffi::Enum)]
pub enum Quantity {
	/// Up to a specific number of items (inclusive). Use when more than one item can be requested
	/// but is limited (e.g., because of per customer or inventory limits).
	///
	/// May be used with `NonZeroU64::new(1)` but prefer to use [`Quantity::One`] if only one item
	/// is supported.
	Bounded(core::num::NonZeroU64),
	/// One or more items. Use when more than one item can be requested without any limit.
	Unbounded,
	/// Only one item. Use when only a single item can be requested.
	One,
}
impl Quantity {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::offer::Quantity) -> Self {
		match native {
			lightning::offers::offer::Quantity::Bounded(orig_a, ..) => Quantity::Bounded(Clone::clone(orig_a)),
			lightning::offers::offer::Quantity::Unbounded => Quantity::Unbounded,
			lightning::offers::offer::Quantity::One => Quantity::One,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Quantity are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::offer::Quantity {
		match self {
			Quantity::Bounded(orig_a) => lightning::offers::offer::Quantity::Bounded(orig_a),
			Quantity::Unbounded => lightning::offers::offer::Quantity::Unbounded,
			Quantity::One => lightning::offers::offer::Quantity::One,
		}
	}
}

/// An error indicating that a currency code is invalid.
///
/// A valid currency code must follow the ISO 4217 standard:
/// - Exactly 3 characters in length.
/// - Consist only of uppercase ASCII letters (A–Z).
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq)]
pub struct CurrencyCodeError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::CurrencyCodeError>,
}
impl core::fmt::Debug for CurrencyCodeError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for CurrencyCodeError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CurrencyCodeError {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl CurrencyCodeError {
	/// Constructs a new CurrencyCodeError given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::offer::CurrencyCodeError) }
	}
	/// Creates a copy of this CurrencyCodeError: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
