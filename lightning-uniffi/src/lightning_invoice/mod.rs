// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This crate provides data structures to represent
//! [lightning BOLT11](https://github.com/lightning/bolts/blob/master/11-payment-encoding.md)
//! invoices and functions to create, encode and decode these. If you just want to use the standard
//! en-/decoding functionality this should get you started:
//!
//!   * For parsing use `str::parse::<Bolt11Invoice>(&self)` (see [`Bolt11Invoice::from_str`])
//!   * For constructing invoices use the [`InvoiceBuilder`]
//!   * For serializing invoices use the [`Display`]/[`ToString`] traits
//!
//! [`Bolt11Invoice::from_str`]: crate::Bolt11Invoice#impl-FromStr
pub mod constants;

/// Errors that indicate what is wrong with the invoice. They have some granularity for debug
/// reasons, but should generally result in an \"invalid BOLT11 invoice\" message for the user.
#[derive(uniffi::Object)]
pub struct Bolt11ParseError {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::Bolt11ParseError,
}

/// Indicates that something went wrong while parsing or validating the invoice. Parsing errors
/// should be mostly seen as opaque and are only there for debugging reasons. Semantic errors
/// like wrong signatures, missing fields etc. could mean that someone tampered with the invoice.
#[derive(uniffi::Object)]
pub struct ParseOrSemanticError {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::ParseOrSemanticError,
}

/// Represents a syntactically and semantically correct lightning BOLT11 invoice.
///
/// There are three ways to construct a `Bolt11Invoice`:
///  1. using [`InvoiceBuilder`]
///  2. using [`Bolt11Invoice::from_signed`]
///  3. using `str::parse::<Bolt11Invoice>(&str)` (see [`Bolt11Invoice::from_str`])
///
/// [`Bolt11Invoice::from_str`]: crate::Bolt11Invoice#impl-FromStr
#[derive(uniffi::Object)]
pub struct Bolt11Invoice {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::Bolt11Invoice,
}

/// Represents the description of an invoice which has to be either a directly included string or
/// a hash of a description provided out of band.
#[derive(uniffi::Object)]
pub struct Bolt11InvoiceDescription {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::Bolt11InvoiceDescription,
}

/// Represents a signed [`RawBolt11Invoice`] with cached hash. The signature is not checked and may be
/// invalid.
///
/// # Invariants
/// The hash has to be either from the deserialized invoice or from the serialized [`RawBolt11Invoice`].
#[derive(uniffi::Object)]
pub struct SignedRawBolt11Invoice {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::SignedRawBolt11Invoice,
}

/// Represents an syntactically correct [`Bolt11Invoice`] for a payment on the lightning network,
/// but without the signature information.
/// Decoding and encoding should not lead to information loss but may lead to different hashes.
///
/// For methods without docs see the corresponding methods in [`Bolt11Invoice`].
#[derive(uniffi::Object)]
pub struct RawBolt11Invoice {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::RawBolt11Invoice,
}
#[uniffi::export]
impl RawBolt11Invoice {
	/// data part
	pub fn get_data(&self) -> std::sync::Arc<crate::lightning_invoice::RawDataPart> {
		let inner_val = &self.inner.data;
		std::sync::Arc::new(crate::lightning_invoice::RawDataPart { inner: Clone::clone(inner_val) })
	}
}

/// Data of the [`RawBolt11Invoice`] that is encoded in the data part
#[derive(uniffi::Object)]
pub struct RawDataPart {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::RawDataPart,
}
#[uniffi::export]
impl RawDataPart {
	/// generation time of the invoice
	pub fn get_timestamp(&self) -> std::sync::Arc<crate::lightning_invoice::PositiveTimestamp> {
		let inner_val = &self.inner.timestamp;
		std::sync::Arc::new(crate::lightning_invoice::PositiveTimestamp { inner: Clone::clone(inner_val) })
	}
}

/// A timestamp that refers to a date after 1 January 1970.
///
/// # Invariants
///
/// The Unix timestamp representing the stored time has to be positive and no greater than
/// [`MAX_TIMESTAMP`].
#[derive(uniffi::Object)]
pub struct PositiveTimestamp {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::PositiveTimestamp,
}

/// SI prefixes for the human readable part
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SiPrefix {
	/// 10^-3
	Milli,
	/// 10^-6
	Micro,
	/// 10^-9
	Nano,
	/// 10^-12
	Pico,
}
impl SiPrefix {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::SiPrefix) -> Self {
		match native {
			lightning_invoice::SiPrefix::Milli => SiPrefix::Milli,
			lightning_invoice::SiPrefix::Micro => SiPrefix::Micro,
			lightning_invoice::SiPrefix::Nano => SiPrefix::Nano,
			lightning_invoice::SiPrefix::Pico => SiPrefix::Pico,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SiPrefix are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_invoice::SiPrefix {
		match self {
			SiPrefix::Milli => lightning_invoice::SiPrefix::Milli,
			SiPrefix::Micro => lightning_invoice::SiPrefix::Micro,
			SiPrefix::Nano => lightning_invoice::SiPrefix::Nano,
			SiPrefix::Pico => lightning_invoice::SiPrefix::Pico,
		}
	}
}

/// Enum representing the crypto currencies (or networks) supported by this library
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Currency {
	/// Bitcoin mainnet
	Bitcoin,
	/// Bitcoin testnet
	BitcoinTestnet,
	/// Bitcoin regtest
	Regtest,
	/// Bitcoin simnet
	Simnet,
	/// Bitcoin signet
	Signet,
}
impl Currency {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::Currency) -> Self {
		match native {
			lightning_invoice::Currency::Bitcoin => Currency::Bitcoin,
			lightning_invoice::Currency::BitcoinTestnet => Currency::BitcoinTestnet,
			lightning_invoice::Currency::Regtest => Currency::Regtest,
			lightning_invoice::Currency::Simnet => Currency::Simnet,
			lightning_invoice::Currency::Signet => Currency::Signet,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Currency are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_invoice::Currency {
		match self {
			Currency::Bitcoin => lightning_invoice::Currency::Bitcoin,
			Currency::BitcoinTestnet => lightning_invoice::Currency::BitcoinTestnet,
			Currency::Regtest => lightning_invoice::Currency::Regtest,
			Currency::Simnet => lightning_invoice::Currency::Simnet,
			Currency::Signet => lightning_invoice::Currency::Signet,
		}
	}
}

/// SHA-256 hash
#[derive(uniffi::Object)]
pub struct Sha256 {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::Sha256,
}

/// Description string
///
/// # Invariants
/// The description can be at most 639 __bytes__ long
#[derive(uniffi::Object)]
pub struct Description {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::Description,
}

/// Payee public key
#[derive(uniffi::Object)]
pub struct PayeePubKey {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::PayeePubKey,
}
#[uniffi::export]
impl PayeePubKey {
	/// Constructs a new PayeePubKey given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: lightning_invoice::PayeePubKey(
			a_arg,
		) }
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.0;
		Clone::clone(inner_val)
	}
}

/// Positive duration that defines when (relatively to the timestamp) in the future the invoice
/// expires
#[derive(uniffi::Object)]
pub struct ExpiryTime {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::ExpiryTime,
}

/// `min_final_cltv_expiry_delta` to use for the last HTLC in the route
#[derive(uniffi::Object)]
pub struct MinFinalCltvExpiryDelta {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::MinFinalCltvExpiryDelta,
}
#[uniffi::export]
impl MinFinalCltvExpiryDelta {
	/// Constructs a new MinFinalCltvExpiryDelta given each field
	#[uniffi::constructor]
	pub fn new(a_arg: u64) -> Self {
		Self { inner: lightning_invoice::MinFinalCltvExpiryDelta(
			a_arg,
		) }
	}
	pub fn get_a(&self) -> u64 {
		let inner_val = &self.inner.0;
		*inner_val
	}
}

/// Fallback address in case no LN payment is possible
#[derive(uniffi::Object)]
pub struct Fallback {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::Fallback,
}

/// Recoverable signature
#[derive(uniffi::Object)]
pub struct Bolt11InvoiceSignature {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::Bolt11InvoiceSignature,
}

/// Private routing information
///
/// # Invariants
/// The encoded route has to be <1024 5bit characters long (<=639 bytes or <=12 hops)
///
#[derive(uniffi::Object)]
pub struct PrivateRoute {
	/// The underlying native Rust object
	pub(crate) inner: lightning_invoice::PrivateRoute,
}

/// Errors that may occur when constructing a new [`RawBolt11Invoice`] or [`Bolt11Invoice`]
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CreationError {
	/// The supplied description string was longer than 639 __bytes__ (see [`Description::new`])
	DescriptionTooLong,
	/// The specified route has too many hops and can't be encoded
	RouteTooLong,
	/// The Unix timestamp of the supplied date is less than zero or greater than 35-bits
	TimestampOutOfBounds,
	/// The supplied millisatoshi amount was greater than the total bitcoin supply.
	InvalidAmount,
	/// Route hints were required for this invoice and were missing.
	MissingRouteHints,
	/// The provided `min_final_cltv_expiry_delta` was less than rust-lightning's minimum.
	MinFinalCltvExpiryDeltaTooShort,
}
impl CreationError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::CreationError) -> Self {
		match native {
			lightning_invoice::CreationError::DescriptionTooLong => CreationError::DescriptionTooLong,
			lightning_invoice::CreationError::RouteTooLong => CreationError::RouteTooLong,
			lightning_invoice::CreationError::TimestampOutOfBounds => CreationError::TimestampOutOfBounds,
			lightning_invoice::CreationError::InvalidAmount => CreationError::InvalidAmount,
			lightning_invoice::CreationError::MissingRouteHints => CreationError::MissingRouteHints,
			lightning_invoice::CreationError::MinFinalCltvExpiryDeltaTooShort => CreationError::MinFinalCltvExpiryDeltaTooShort,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of CreationError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_invoice::CreationError {
		match self {
			CreationError::DescriptionTooLong => lightning_invoice::CreationError::DescriptionTooLong,
			CreationError::RouteTooLong => lightning_invoice::CreationError::RouteTooLong,
			CreationError::TimestampOutOfBounds => lightning_invoice::CreationError::TimestampOutOfBounds,
			CreationError::InvalidAmount => lightning_invoice::CreationError::InvalidAmount,
			CreationError::MissingRouteHints => lightning_invoice::CreationError::MissingRouteHints,
			CreationError::MinFinalCltvExpiryDeltaTooShort => lightning_invoice::CreationError::MinFinalCltvExpiryDeltaTooShort,
		}
	}
}

/// Errors that may occur when converting a [`RawBolt11Invoice`] to a [`Bolt11Invoice`]. They relate to
/// the requirements sections in BOLT #11
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Bolt11SemanticError {
	/// The invoice is missing the mandatory payment hash
	NoPaymentHash,
	/// The invoice has multiple payment hashes which isn't allowed
	MultiplePaymentHashes,
	/// No description or description hash are part of the invoice
	NoDescription,
	/// The invoice contains multiple descriptions and/or description hashes which isn't allowed
	MultipleDescriptions,
	/// The invoice is missing the mandatory payment secret, which all modern lightning nodes
	/// should provide.
	NoPaymentSecret,
	/// The invoice contains multiple payment secrets
	MultiplePaymentSecrets,
	/// The invoice's features are invalid
	InvalidFeatures,
	/// The invoice's signature is invalid
	InvalidSignature,
	/// The invoice's amount was not a whole number of millisatoshis
	ImpreciseAmount,
}
impl Bolt11SemanticError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::Bolt11SemanticError) -> Self {
		match native {
			lightning_invoice::Bolt11SemanticError::NoPaymentHash => Bolt11SemanticError::NoPaymentHash,
			lightning_invoice::Bolt11SemanticError::MultiplePaymentHashes => Bolt11SemanticError::MultiplePaymentHashes,
			lightning_invoice::Bolt11SemanticError::NoDescription => Bolt11SemanticError::NoDescription,
			lightning_invoice::Bolt11SemanticError::MultipleDescriptions => Bolt11SemanticError::MultipleDescriptions,
			lightning_invoice::Bolt11SemanticError::NoPaymentSecret => Bolt11SemanticError::NoPaymentSecret,
			lightning_invoice::Bolt11SemanticError::MultiplePaymentSecrets => Bolt11SemanticError::MultiplePaymentSecrets,
			lightning_invoice::Bolt11SemanticError::InvalidFeatures => Bolt11SemanticError::InvalidFeatures,
			lightning_invoice::Bolt11SemanticError::InvalidSignature => Bolt11SemanticError::InvalidSignature,
			lightning_invoice::Bolt11SemanticError::ImpreciseAmount => Bolt11SemanticError::ImpreciseAmount,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Bolt11SemanticError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_invoice::Bolt11SemanticError {
		match self {
			Bolt11SemanticError::NoPaymentHash => lightning_invoice::Bolt11SemanticError::NoPaymentHash,
			Bolt11SemanticError::MultiplePaymentHashes => lightning_invoice::Bolt11SemanticError::MultiplePaymentHashes,
			Bolt11SemanticError::NoDescription => lightning_invoice::Bolt11SemanticError::NoDescription,
			Bolt11SemanticError::MultipleDescriptions => lightning_invoice::Bolt11SemanticError::MultipleDescriptions,
			Bolt11SemanticError::NoPaymentSecret => lightning_invoice::Bolt11SemanticError::NoPaymentSecret,
			Bolt11SemanticError::MultiplePaymentSecrets => lightning_invoice::Bolt11SemanticError::MultiplePaymentSecrets,
			Bolt11SemanticError::InvalidFeatures => lightning_invoice::Bolt11SemanticError::InvalidFeatures,
			Bolt11SemanticError::InvalidSignature => lightning_invoice::Bolt11SemanticError::InvalidSignature,
			Bolt11SemanticError::ImpreciseAmount => lightning_invoice::Bolt11SemanticError::ImpreciseAmount,
		}
	}
}
