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
pub struct OfferId {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::OfferId>,
}
#[uniffi::export]
impl OfferId {
	/// Constructs a new OfferId given each field
	#[uniffi::constructor]
	pub fn new(a_arg: Vec<u8>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: std::sync::RwLock::new(lightning::offers::offer::OfferId(
			a_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
		)) })
	}
	/// Serialize the OfferId object into a byte array which can be read by OfferId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OfferId from a byte array, created by OfferId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::offers::offer::OfferId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(OfferId { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Get the string representation of a OfferId
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
	pub fn get_a(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.0;
		inner_val.to_vec()
	}
	pub fn set_a(&self, val: Vec<u8>) -> Result<(), crate::LdkError> {
		self.inner.write().unwrap().0 = val.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?;
		Ok(())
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
	pub fn get_offer(&self) -> std::sync::Arc<crate::lightning::offers::offer::Offer> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.offer;
		std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The offer itself.
	///
	/// When you resolve this into an [`InvoiceRequestBuilder`] you *must* call
	/// [`InvoiceRequestBuilder::sourced_from_human_readable_name`].
	///
	/// If you call [`Self::request_invoice`] rather than [`Offer::request_invoice`] this will be
	/// handled for you.
	pub fn set_offer(&self, val: std::sync::Arc<crate::lightning::offers::offer::Offer>) {
		self.inner.write().unwrap().offer = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The human readable name which was resolved to fetch the [`Self::offer`].
	pub fn get_hrn(&self) -> std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.hrn;
		std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The human readable name which was resolved to fetch the [`Self::offer`].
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
	pub fn request_invoice(&self, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, payment_id: lightning::ln::channelmanager::PaymentId, payer_note: Option<String>, sourced_from_human_readable_name: Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>>) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, crate::LdkError> {
		let this_guard = self.inner.read().unwrap();
		let mut builder = <lightning::offers::offer::OfferFromHrn>::request_invoice(&*this_guard, &*expanded_key.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &bitcoin::secp256k1::global::SECP256K1, payment_id);
		let mut builder = match builder {
			Ok(builder) => builder,
			Err(e) => return Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		};
		if let Some(setter_val) = payer_note { builder.payer_note(setter_val); }
		if let Some(setter_val) = sourced_from_human_readable_name { builder.sourced_from_human_readable_name({ let inner_lock = setter_val.inner.read().unwrap(); Clone::clone(&*inner_lock) }); }
		let mut ret = builder.build_and_sign();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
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
pub struct Offer {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::Offer>,
}
#[uniffi::export]
impl Offer {
	/// Serialize the Offer object into a byte array which can be read by Offer::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Offer from a byte array, created by Offer::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::offers::offer::Offer as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Offer { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Parse a Offer from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, crate::LdkError> {
		match <lightning::offers::offer::Offer as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Get the string representation of a Offer
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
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
	pub fn paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The quantity of items supported.
	pub fn supported_quantity(&self) -> std::sync::Arc<crate::lightning::offers::offer::Quantity> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		std::sync::Arc::new(crate::lightning::offers::offer::Quantity { inner: std::sync::RwLock::new(ret) })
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
	pub fn request_invoice(&self, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, payment_id: lightning::ln::channelmanager::PaymentId, payer_note: Option<String>, sourced_from_human_readable_name: Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>>) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, crate::LdkError> {
		let this_guard = self.inner.read().unwrap();
		let mut builder = <lightning::offers::offer::Offer>::request_invoice(&*this_guard, &*expanded_key.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &bitcoin::secp256k1::global::SECP256K1, payment_id);
		let mut builder = match builder {
			Ok(builder) => builder,
			Err(e) => return Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		};
		if let Some(setter_val) = payer_note { builder.payer_note(setter_val); }
		if let Some(setter_val) = sourced_from_human_readable_name { builder.sourced_from_human_readable_name({ let inner_lock = setter_val.inner.read().unwrap(); Clone::clone(&*inner_lock) }); }
		let mut ret = builder.build_and_sign();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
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
pub struct CurrencyCode {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::CurrencyCode>,
}
#[uniffi::export]
impl CurrencyCode {
	/// Parse a CurrencyCode from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, crate::LdkError> {
		match <lightning::offers::offer::CurrencyCode as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Get the string representation of a CurrencyCode
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
	/// Creates a new `CurrencyCode` from a 3-byte array.
	///
	/// Returns an error if the bytes are not valid UTF-8 or not all ASCII uppercase.
	#[uniffi::constructor]
	pub fn new(code: Vec<u8>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::offers::offer::CurrencyCode>::new(code.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the currency code as a byte array.
	pub fn as_bytes(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_bytes();
		ret.to_vec()
	}
	/// Returns the currency code as a string slice.
	pub fn as_str(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_str();
		ret.to_owned()
	}
}

/// Quantity of items supported by an [`Offer`].
#[derive(uniffi::Object)]
pub struct Quantity {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::Quantity>,
}
#[uniffi::export]
impl Quantity {
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::offers::offer::Quantity::Bounded(..) => "Bounded".to_owned(),
			lightning::offers::offer::Quantity::Unbounded => "Unbounded".to_owned(),
			lightning::offers::offer::Quantity::One => "One".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Constructs a new Unbounded-variant Quantity
	#[uniffi::constructor]
	pub fn unbounded() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::offer::Quantity::Unbounded) }
	}
	/// Constructs a new One-variant Quantity
	#[uniffi::constructor]
	pub fn one() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::offer::Quantity::One) }
	}
}

/// An error indicating that a currency code is invalid.
///
/// A valid currency code must follow the ISO 4217 standard:
/// - Exactly 3 characters in length.
/// - Consist only of uppercase ASCII letters (A–Z).
#[derive(uniffi::Object)]
pub struct CurrencyCodeError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::offer::CurrencyCodeError>,
}
#[uniffi::export]
impl CurrencyCodeError {
	/// Get the string representation of a CurrencyCodeError
	pub fn to_str(&self) -> String {
		format!("{}", &*self.inner.read().unwrap())
	}
}
