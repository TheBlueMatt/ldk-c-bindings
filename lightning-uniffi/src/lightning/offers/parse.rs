// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Parsing and formatting for bech32 message encoding.

/// Error when parsing a bech32 encoded message using [`str::parse`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct Bolt12ParseError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::parse::Bolt12ParseError>,
}
// (Raised types must implement Display, which the native type does not)
impl core::fmt::Display for Bolt12ParseError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Debug for Bolt12ParseError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Bolt12ParseError {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl Bolt12ParseError {
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::offers::parse::Bolt12ParseError::InvalidContinuation => "InvalidContinuation".to_owned(),
			lightning::offers::parse::Bolt12ParseError::InvalidLeadingWhitespace => "InvalidLeadingWhitespace".to_owned(),
			lightning::offers::parse::Bolt12ParseError::InvalidBech32Hrp => "InvalidBech32Hrp".to_owned(),
			lightning::offers::parse::Bolt12ParseError::Bech32(..) => "Bech32".to_owned(),
			lightning::offers::parse::Bolt12ParseError::InvalidPadding(..) => "InvalidPadding".to_owned(),
			lightning::offers::parse::Bolt12ParseError::Decode(..) => "Decode".to_owned(),
			lightning::offers::parse::Bolt12ParseError::InvalidSemantics(..) => "InvalidSemantics".to_owned(),
			lightning::offers::parse::Bolt12ParseError::InvalidSignature(..) => "InvalidSignature".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the a of a Decode, or None for other variants
	pub fn decode_a(&self) -> Option<crate::lightning::ln::msgs::DecodeError> {
		if let lightning::offers::parse::Bolt12ParseError::Decode(a, ..) = &*self.inner.read().unwrap() {
			Some(crate::lightning::ln::msgs::DecodeError::from_native(a))
		} else { None }
	}
	/// Returns the a of a InvalidSemantics, or None for other variants
	pub fn invalid_semantics_a(&self) -> Option<crate::lightning::offers::parse::Bolt12SemanticError> {
		if let lightning::offers::parse::Bolt12ParseError::InvalidSemantics(a, ..) = &*self.inner.read().unwrap() {
			Some(crate::lightning::offers::parse::Bolt12SemanticError::from_native(a))
		} else { None }
	}
	/// Returns the a of a InvalidSignature, or None for other variants
	pub fn invalid_signature_a(&self) -> Option<crate::Secp256k1Error> {
		if let lightning::offers::parse::Bolt12ParseError::InvalidSignature(a, ..) = &*self.inner.read().unwrap() {
			Some(crate::Secp256k1Error::from_native(a))
		} else { None }
	}
	/// Creates a copy of this Bolt12ParseError: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
// (Exported as functions below)
impl Bolt12ParseError {
	/// Constructs a Bolt12ParseError from a DecodeError
	pub fn from_decode_error(value: crate::lightning::ln::msgs::DecodeError) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::from(value.into_native())) }
	}
	/// Constructs a Bolt12ParseError from a Bolt12SemanticError
	pub fn from_bolt12_semantic_error(value: crate::lightning::offers::parse::Bolt12SemanticError) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::from(value.into_native())) }
	}
	/// Constructs a Bolt12ParseError from a Secp256k1Error
	pub fn from_secp256k1_error(value: crate::Secp256k1Error) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::from(<bitcoin::secp256k1::Error>::from(value.into_native()))) }
	}
	/// Constructs a new InvalidContinuation-variant Bolt12ParseError
	pub fn invalid_continuation() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::InvalidContinuation) }
	}
	/// Constructs a new InvalidLeadingWhitespace-variant Bolt12ParseError
	pub fn invalid_leading_whitespace() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::InvalidLeadingWhitespace) }
	}
	/// Constructs a new InvalidBech32Hrp-variant Bolt12ParseError
	pub fn invalid_bech32_hrp() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::InvalidBech32Hrp) }
	}
	/// Constructs a new Decode-variant Bolt12ParseError
	pub fn decode(a_arg: crate::lightning::ln::msgs::DecodeError) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::Decode(
			a_arg.into_native(),
		)) }
	}
	/// Constructs a new InvalidSemantics-variant Bolt12ParseError
	pub fn invalid_semantics(a_arg: crate::lightning::offers::parse::Bolt12SemanticError) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::InvalidSemantics(
			a_arg.into_native(),
		)) }
	}
	/// Constructs a new InvalidSignature-variant Bolt12ParseError
	pub fn invalid_signature(a_arg: crate::Secp256k1Error) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::parse::Bolt12ParseError::InvalidSignature(
			<bitcoin::secp256k1::Error>::from(a_arg.into_native()),
		)) }
	}
}

/// Constructs a Bolt12ParseError from a DecodeError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_from_decode_error(value: crate::lightning::ln::msgs::DecodeError) -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::from_decode_error(value))
}

/// Constructs a Bolt12ParseError from a Bolt12SemanticError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_from_bolt12_semantic_error(value: crate::lightning::offers::parse::Bolt12SemanticError) -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::from_bolt12_semantic_error(value))
}

/// Constructs a Bolt12ParseError from a Secp256k1Error
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_from_secp256k1_error(value: crate::Secp256k1Error) -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::from_secp256k1_error(value))
}

/// Constructs a new InvalidContinuation-variant Bolt12ParseError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_invalid_continuation() -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::invalid_continuation())
}

/// Constructs a new InvalidLeadingWhitespace-variant Bolt12ParseError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_invalid_leading_whitespace() -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::invalid_leading_whitespace())
}

/// Constructs a new InvalidBech32Hrp-variant Bolt12ParseError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_invalid_bech32_hrp() -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::invalid_bech32_hrp())
}

/// Constructs a new Decode-variant Bolt12ParseError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_decode(a_arg: crate::lightning::ln::msgs::DecodeError) -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::decode(a_arg))
}

/// Constructs a new InvalidSemantics-variant Bolt12ParseError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_invalid_semantics(a_arg: crate::lightning::offers::parse::Bolt12SemanticError) -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::invalid_semantics(a_arg))
}

/// Constructs a new InvalidSignature-variant Bolt12ParseError
///
/// (A constructor of Bolt12ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt12_parse_error_invalid_signature(a_arg: crate::Secp256k1Error) -> std::sync::Arc<Bolt12ParseError> {
	std::sync::Arc::new(Bolt12ParseError::invalid_signature(a_arg))
}

/// Error when interpreting a TLV stream as a specific type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum Bolt12SemanticError {
	/// The current system time is past the offer or invoice's expiration.
	AlreadyExpired,
	/// The provided chain hash does not correspond to a supported chain.
	UnsupportedChain,
	/// A chain was provided but was not expected.
	UnexpectedChain,
	/// An amount was expected but was missing.
	MissingAmount,
	/// The amount exceeded the total bitcoin supply or didn't match an expected amount.
	InvalidAmount,
	/// The currency code did not contain valid ASCII uppercase letters.
	InvalidCurrencyCode,
	/// An amount was provided but was not sufficient in value.
	InsufficientAmount,
	/// An amount was provided but was not expected.
	UnexpectedAmount,
	/// A currency was provided that is not supported.
	UnsupportedCurrency,
	/// A feature was required but is unknown.
	UnknownRequiredFeatures,
	/// Features were provided but were not expected.
	UnexpectedFeatures,
	/// A required description was not provided.
	MissingDescription,
	/// An issuer's signing pubkey was not provided.
	MissingIssuerSigningPubkey,
	/// An issuer's signing pubkey was provided but was not expected.
	UnexpectedIssuerSigningPubkey,
	/// A quantity was expected but was missing.
	MissingQuantity,
	/// An unsupported quantity was provided.
	InvalidQuantity,
	/// A quantity or quantity bounds was provided but was not expected.
	UnexpectedQuantity,
	/// Metadata could not be used to verify the offers message.
	InvalidMetadata,
	/// Metadata was provided but was not expected.
	UnexpectedMetadata,
	/// Payer metadata was expected but was missing.
	MissingPayerMetadata,
	/// A payer signing pubkey was expected but was missing.
	MissingPayerSigningPubkey,
	/// The payment id for a refund or request is already in use.
	DuplicatePaymentId,
	/// Blinded paths were expected but were missing.
	MissingPaths,
	/// Blinded paths were provided but were not expected.
	UnexpectedPaths,
	/// The blinded payinfo given does not match the number of blinded path hops.
	InvalidPayInfo,
	/// An invoice creation time was expected but was missing.
	MissingCreationTime,
	/// An invoice payment hash was expected but was missing.
	MissingPaymentHash,
	/// An invoice payment hash was provided but was not expected.
	UnexpectedPaymentHash,
	/// A signing pubkey was not provided.
	MissingSigningPubkey,
	/// A signing pubkey was provided but a different one was expected.
	InvalidSigningPubkey,
	/// A signature was expected but was missing.
	MissingSignature,
	/// A Human Readable Name was provided but was not expected (i.e. was included in a
	/// [`Refund`]).
	///
	/// [`Refund`]: super::refund::Refund
	UnexpectedHumanReadableName,
}
impl Bolt12SemanticError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::parse::Bolt12SemanticError) -> Self {
		match native {
			lightning::offers::parse::Bolt12SemanticError::AlreadyExpired => Bolt12SemanticError::AlreadyExpired,
			lightning::offers::parse::Bolt12SemanticError::UnsupportedChain => Bolt12SemanticError::UnsupportedChain,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedChain => Bolt12SemanticError::UnexpectedChain,
			lightning::offers::parse::Bolt12SemanticError::MissingAmount => Bolt12SemanticError::MissingAmount,
			lightning::offers::parse::Bolt12SemanticError::InvalidAmount => Bolt12SemanticError::InvalidAmount,
			lightning::offers::parse::Bolt12SemanticError::InvalidCurrencyCode => Bolt12SemanticError::InvalidCurrencyCode,
			lightning::offers::parse::Bolt12SemanticError::InsufficientAmount => Bolt12SemanticError::InsufficientAmount,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedAmount => Bolt12SemanticError::UnexpectedAmount,
			lightning::offers::parse::Bolt12SemanticError::UnsupportedCurrency => Bolt12SemanticError::UnsupportedCurrency,
			lightning::offers::parse::Bolt12SemanticError::UnknownRequiredFeatures => Bolt12SemanticError::UnknownRequiredFeatures,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedFeatures => Bolt12SemanticError::UnexpectedFeatures,
			lightning::offers::parse::Bolt12SemanticError::MissingDescription => Bolt12SemanticError::MissingDescription,
			lightning::offers::parse::Bolt12SemanticError::MissingIssuerSigningPubkey => Bolt12SemanticError::MissingIssuerSigningPubkey,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedIssuerSigningPubkey => Bolt12SemanticError::UnexpectedIssuerSigningPubkey,
			lightning::offers::parse::Bolt12SemanticError::MissingQuantity => Bolt12SemanticError::MissingQuantity,
			lightning::offers::parse::Bolt12SemanticError::InvalidQuantity => Bolt12SemanticError::InvalidQuantity,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedQuantity => Bolt12SemanticError::UnexpectedQuantity,
			lightning::offers::parse::Bolt12SemanticError::InvalidMetadata => Bolt12SemanticError::InvalidMetadata,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedMetadata => Bolt12SemanticError::UnexpectedMetadata,
			lightning::offers::parse::Bolt12SemanticError::MissingPayerMetadata => Bolt12SemanticError::MissingPayerMetadata,
			lightning::offers::parse::Bolt12SemanticError::MissingPayerSigningPubkey => Bolt12SemanticError::MissingPayerSigningPubkey,
			lightning::offers::parse::Bolt12SemanticError::DuplicatePaymentId => Bolt12SemanticError::DuplicatePaymentId,
			lightning::offers::parse::Bolt12SemanticError::MissingPaths => Bolt12SemanticError::MissingPaths,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedPaths => Bolt12SemanticError::UnexpectedPaths,
			lightning::offers::parse::Bolt12SemanticError::InvalidPayInfo => Bolt12SemanticError::InvalidPayInfo,
			lightning::offers::parse::Bolt12SemanticError::MissingCreationTime => Bolt12SemanticError::MissingCreationTime,
			lightning::offers::parse::Bolt12SemanticError::MissingPaymentHash => Bolt12SemanticError::MissingPaymentHash,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedPaymentHash => Bolt12SemanticError::UnexpectedPaymentHash,
			lightning::offers::parse::Bolt12SemanticError::MissingSigningPubkey => Bolt12SemanticError::MissingSigningPubkey,
			lightning::offers::parse::Bolt12SemanticError::InvalidSigningPubkey => Bolt12SemanticError::InvalidSigningPubkey,
			lightning::offers::parse::Bolt12SemanticError::MissingSignature => Bolt12SemanticError::MissingSignature,
			lightning::offers::parse::Bolt12SemanticError::UnexpectedHumanReadableName => Bolt12SemanticError::UnexpectedHumanReadableName,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Bolt12SemanticError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::offers::parse::Bolt12SemanticError {
		match self {
			Bolt12SemanticError::AlreadyExpired => lightning::offers::parse::Bolt12SemanticError::AlreadyExpired,
			Bolt12SemanticError::UnsupportedChain => lightning::offers::parse::Bolt12SemanticError::UnsupportedChain,
			Bolt12SemanticError::UnexpectedChain => lightning::offers::parse::Bolt12SemanticError::UnexpectedChain,
			Bolt12SemanticError::MissingAmount => lightning::offers::parse::Bolt12SemanticError::MissingAmount,
			Bolt12SemanticError::InvalidAmount => lightning::offers::parse::Bolt12SemanticError::InvalidAmount,
			Bolt12SemanticError::InvalidCurrencyCode => lightning::offers::parse::Bolt12SemanticError::InvalidCurrencyCode,
			Bolt12SemanticError::InsufficientAmount => lightning::offers::parse::Bolt12SemanticError::InsufficientAmount,
			Bolt12SemanticError::UnexpectedAmount => lightning::offers::parse::Bolt12SemanticError::UnexpectedAmount,
			Bolt12SemanticError::UnsupportedCurrency => lightning::offers::parse::Bolt12SemanticError::UnsupportedCurrency,
			Bolt12SemanticError::UnknownRequiredFeatures => lightning::offers::parse::Bolt12SemanticError::UnknownRequiredFeatures,
			Bolt12SemanticError::UnexpectedFeatures => lightning::offers::parse::Bolt12SemanticError::UnexpectedFeatures,
			Bolt12SemanticError::MissingDescription => lightning::offers::parse::Bolt12SemanticError::MissingDescription,
			Bolt12SemanticError::MissingIssuerSigningPubkey => lightning::offers::parse::Bolt12SemanticError::MissingIssuerSigningPubkey,
			Bolt12SemanticError::UnexpectedIssuerSigningPubkey => lightning::offers::parse::Bolt12SemanticError::UnexpectedIssuerSigningPubkey,
			Bolt12SemanticError::MissingQuantity => lightning::offers::parse::Bolt12SemanticError::MissingQuantity,
			Bolt12SemanticError::InvalidQuantity => lightning::offers::parse::Bolt12SemanticError::InvalidQuantity,
			Bolt12SemanticError::UnexpectedQuantity => lightning::offers::parse::Bolt12SemanticError::UnexpectedQuantity,
			Bolt12SemanticError::InvalidMetadata => lightning::offers::parse::Bolt12SemanticError::InvalidMetadata,
			Bolt12SemanticError::UnexpectedMetadata => lightning::offers::parse::Bolt12SemanticError::UnexpectedMetadata,
			Bolt12SemanticError::MissingPayerMetadata => lightning::offers::parse::Bolt12SemanticError::MissingPayerMetadata,
			Bolt12SemanticError::MissingPayerSigningPubkey => lightning::offers::parse::Bolt12SemanticError::MissingPayerSigningPubkey,
			Bolt12SemanticError::DuplicatePaymentId => lightning::offers::parse::Bolt12SemanticError::DuplicatePaymentId,
			Bolt12SemanticError::MissingPaths => lightning::offers::parse::Bolt12SemanticError::MissingPaths,
			Bolt12SemanticError::UnexpectedPaths => lightning::offers::parse::Bolt12SemanticError::UnexpectedPaths,
			Bolt12SemanticError::InvalidPayInfo => lightning::offers::parse::Bolt12SemanticError::InvalidPayInfo,
			Bolt12SemanticError::MissingCreationTime => lightning::offers::parse::Bolt12SemanticError::MissingCreationTime,
			Bolt12SemanticError::MissingPaymentHash => lightning::offers::parse::Bolt12SemanticError::MissingPaymentHash,
			Bolt12SemanticError::UnexpectedPaymentHash => lightning::offers::parse::Bolt12SemanticError::UnexpectedPaymentHash,
			Bolt12SemanticError::MissingSigningPubkey => lightning::offers::parse::Bolt12SemanticError::MissingSigningPubkey,
			Bolt12SemanticError::InvalidSigningPubkey => lightning::offers::parse::Bolt12SemanticError::InvalidSigningPubkey,
			Bolt12SemanticError::MissingSignature => lightning::offers::parse::Bolt12SemanticError::MissingSignature,
			Bolt12SemanticError::UnexpectedHumanReadableName => lightning::offers::parse::Bolt12SemanticError::UnexpectedHumanReadableName,
		}
	}
}
impl core::fmt::Display for Bolt12SemanticError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			Bolt12SemanticError::AlreadyExpired { .. } => "AlreadyExpired",
			Bolt12SemanticError::UnsupportedChain { .. } => "UnsupportedChain",
			Bolt12SemanticError::UnexpectedChain { .. } => "UnexpectedChain",
			Bolt12SemanticError::MissingAmount { .. } => "MissingAmount",
			Bolt12SemanticError::InvalidAmount { .. } => "InvalidAmount",
			Bolt12SemanticError::InvalidCurrencyCode { .. } => "InvalidCurrencyCode",
			Bolt12SemanticError::InsufficientAmount { .. } => "InsufficientAmount",
			Bolt12SemanticError::UnexpectedAmount { .. } => "UnexpectedAmount",
			Bolt12SemanticError::UnsupportedCurrency { .. } => "UnsupportedCurrency",
			Bolt12SemanticError::UnknownRequiredFeatures { .. } => "UnknownRequiredFeatures",
			Bolt12SemanticError::UnexpectedFeatures { .. } => "UnexpectedFeatures",
			Bolt12SemanticError::MissingDescription { .. } => "MissingDescription",
			Bolt12SemanticError::MissingIssuerSigningPubkey { .. } => "MissingIssuerSigningPubkey",
			Bolt12SemanticError::UnexpectedIssuerSigningPubkey { .. } => "UnexpectedIssuerSigningPubkey",
			Bolt12SemanticError::MissingQuantity { .. } => "MissingQuantity",
			Bolt12SemanticError::InvalidQuantity { .. } => "InvalidQuantity",
			Bolt12SemanticError::UnexpectedQuantity { .. } => "UnexpectedQuantity",
			Bolt12SemanticError::InvalidMetadata { .. } => "InvalidMetadata",
			Bolt12SemanticError::UnexpectedMetadata { .. } => "UnexpectedMetadata",
			Bolt12SemanticError::MissingPayerMetadata { .. } => "MissingPayerMetadata",
			Bolt12SemanticError::MissingPayerSigningPubkey { .. } => "MissingPayerSigningPubkey",
			Bolt12SemanticError::DuplicatePaymentId { .. } => "DuplicatePaymentId",
			Bolt12SemanticError::MissingPaths { .. } => "MissingPaths",
			Bolt12SemanticError::UnexpectedPaths { .. } => "UnexpectedPaths",
			Bolt12SemanticError::InvalidPayInfo { .. } => "InvalidPayInfo",
			Bolt12SemanticError::MissingCreationTime { .. } => "MissingCreationTime",
			Bolt12SemanticError::MissingPaymentHash { .. } => "MissingPaymentHash",
			Bolt12SemanticError::UnexpectedPaymentHash { .. } => "UnexpectedPaymentHash",
			Bolt12SemanticError::MissingSigningPubkey { .. } => "MissingSigningPubkey",
			Bolt12SemanticError::InvalidSigningPubkey { .. } => "InvalidSigningPubkey",
			Bolt12SemanticError::MissingSignature { .. } => "MissingSignature",
			Bolt12SemanticError::UnexpectedHumanReadableName { .. } => "UnexpectedHumanReadableName",
		})
	}
}
impl std::error::Error for Bolt12SemanticError {}
