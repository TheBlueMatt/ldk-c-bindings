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
#[derive(Clone, uniffi::Enum)]
pub enum ParseOrSemanticError {
	/// The invoice couldn't be decoded
	ParseError(std::sync::Arc<crate::lightning_invoice::Bolt11ParseError>),
	/// The invoice could be decoded but violates the BOLT11 standard
	SemanticError(crate::lightning_invoice::Bolt11SemanticError),
}
impl ParseOrSemanticError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::ParseOrSemanticError) -> Self {
		match native {
			lightning_invoice::ParseOrSemanticError::ParseError(orig_a, ..) => ParseOrSemanticError::ParseError(std::sync::Arc::new(crate::lightning_invoice::Bolt11ParseError { inner: Clone::clone(orig_a) })),
			lightning_invoice::ParseOrSemanticError::SemanticError(orig_a, ..) => ParseOrSemanticError::SemanticError(crate::lightning_invoice::Bolt11SemanticError::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ParseOrSemanticError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_invoice::ParseOrSemanticError {
		match self {
			ParseOrSemanticError::ParseError(orig_a) => lightning_invoice::ParseOrSemanticError::ParseError(Clone::clone(&orig_a.inner)),
			ParseOrSemanticError::SemanticError(orig_a) => lightning_invoice::ParseOrSemanticError::SemanticError(orig_a.into_native()),
		}
	}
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
#[uniffi::export]
impl Bolt11Invoice {
	/// The hash of the [`RawBolt11Invoice`] that was signed.
	pub fn signable_hash(&self) -> Vec<u8> {
		let mut ret = self.inner.signable_hash();
		ret.to_vec()
	}
	/// Check that the invoice is signed correctly
	pub fn check_signature(&self) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.check_signature();
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Constructs a `Bolt11Invoice` from a [`SignedRawBolt11Invoice`] by checking all its invariants.
	/// ```
	/// use lightning_invoice::*;
	///
	/// let invoice = \"lnbc100p1psj9jhxdqud3jxktt5w46x7unfv9kz6mn0v3jsnp4q0d3p2sfluzdx45tqcs\\
	/// h2pu5qc7lgq0xs578ngs6s0s68ua4h7cvspp5q6rmq35js88zp5dvwrv9m459tnk2zunwj5jalqtyxqulh0l\\
	/// 5gflssp5nf55ny5gcrfl30xuhzj3nphgj27rstekmr9fw3ny5989s300gyus9qyysgqcqpcrzjqw2sxwe993\\
	/// h5pcm4dxzpvttgza8zhkqxpgffcrf5v25nwpr3cmfg7z54kuqq8rgqqqqqqqq2qqqqq9qq9qrzjqd0ylaqcl\\
	/// j9424x9m8h2vcukcgnm6s56xfgu3j78zyqzhgs4hlpzvznlugqq9vsqqqqqqqlgqqqqqeqq9qrzjqwldmj9d\\
	/// ha74df76zhx6l9we0vjdquygcdt3kssupehe64g6yyp5yz5rhuqqwccqqyqqqqlgqqqqjcqq9qrzjqf9e58a\\
	/// guqr0rcun0ajlvmzq3ek63cw2w282gv3z5uupmuwvgjtq2z55qsqqg6qqqyqqqrtnqqqzq3cqygrzjqvphms\\
	/// ywntrrhqjcraumvc4y6r8v4z5v593trte429v4hredj7ms5z52usqq9ngqqqqqqqlgqqqqqqgq9qrzjq2v0v\\
	/// p62g49p7569ev48cmulecsxe59lvaw3wlxm7r982zxa9zzj7z5l0cqqxusqqyqqqqlgqqqqqzsqygarl9fh3\\
	/// 8s0gyuxjjgux34w75dnc6xp2l35j7es3jd4ugt3lu0xzre26yg5m7ke54n2d5sym4xcmxtl8238xxvw5h5h5\\
	/// j5r6drg6k6zcqj0fcwg\";
	///
	/// let signed = invoice.parse::<SignedRawBolt11Invoice>().unwrap();
	///
	/// assert!(Bolt11Invoice::from_signed(signed).is_ok());
	/// ```
	#[uniffi::constructor]
	pub fn from_signed(signed_invoice: std::sync::Arc<crate::lightning_invoice::SignedRawBolt11Invoice>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_invoice::Bolt11Invoice>::from_signed(Clone::clone(&signed_invoice.inner));
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the `Bolt11Invoice`'s timestamp (should equal its creation time)
	pub fn timestamp(&self) -> std::time::SystemTime {
		let mut ret = self.inner.timestamp();
		ret
	}
	/// Returns the `Bolt11Invoice`'s timestamp as a duration since the Unix epoch
	pub fn duration_since_epoch(&self) -> std::time::Duration {
		let mut ret = self.inner.duration_since_epoch();
		ret
	}
	/// Returns the hash to which we will receive the preimage on completion of the payment
	pub fn payment_hash(&self) -> bitcoin::hashes::sha256::Hash {
		let mut ret = self.inner.payment_hash();
		Clone::clone(ret)
	}
	/// Get the payment secret if one was included in the invoice
	pub fn payment_secret(&self) -> lightning_types::payment::PaymentSecret {
		let mut ret = self.inner.payment_secret();
		Clone::clone(ret)
	}
	/// Get the invoice's payee public key.
	///
	/// This uses the explicitly included payee public key, if present, otherwise it recovers the
	/// payee public key from the signature. Prefer [`Self::get_payee_pub_key`] for clarity.
	pub fn recover_payee_pub_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.inner.recover_payee_pub_key();
		ret
	}
	/// Get the invoice's payee public key, preferring an explicitly included payee public key and
	/// falling back to recovering the key from the signature.
	pub fn get_payee_pub_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.inner.get_payee_pub_key();
		ret
	}
	/// Returns the Duration since the Unix epoch at which the invoice expires.
	/// Returning None if overflow occurred.
	pub fn expires_at(&self) -> Option<std::time::Duration> {
		let mut ret = self.inner.expires_at();
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns the invoice's expiry time, if present, otherwise [`DEFAULT_EXPIRY_TIME`].
	pub fn expiry_time(&self) -> std::time::Duration {
		let mut ret = self.inner.expiry_time();
		ret
	}
	/// Returns whether the invoice has expired.
	pub fn is_expired(&self) -> bool {
		let mut ret = self.inner.is_expired();
		ret
	}
	/// Returns the Duration remaining until the invoice expires.
	pub fn duration_until_expiry(&self) -> std::time::Duration {
		let mut ret = self.inner.duration_until_expiry();
		ret
	}
	/// Returns the Duration remaining until the invoice expires given the current time.
	/// `time` is the timestamp as a duration since the Unix epoch.
	pub fn expiration_remaining_from_epoch(&self, time: std::time::Duration) -> std::time::Duration {
		let mut ret = self.inner.expiration_remaining_from_epoch(time);
		ret
	}
	/// Returns whether the expiry time would pass at the given point in time.
	/// `at_time` is the timestamp as a duration since the Unix epoch.
	pub fn would_expire(&self, at_time: std::time::Duration) -> bool {
		let mut ret = self.inner.would_expire(at_time);
		ret
	}
	/// Returns the invoice's `min_final_cltv_expiry_delta` time, if present, otherwise
	/// [`DEFAULT_MIN_FINAL_CLTV_EXPIRY_DELTA`].
	pub fn min_final_cltv_expiry_delta(&self) -> u64 {
		let mut ret = self.inner.min_final_cltv_expiry_delta();
		ret
	}
	/// Returns a list of all routes included in the invoice as the underlying hints
	pub fn route_hints(&self) -> Vec<std::sync::Arc<crate::lightning_types::routing::RouteHint>> {
		let mut ret = self.inner.route_hints();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning_types::routing::RouteHint { inner: inner_ret })).collect()
	}
	/// Returns the currency for which the invoice was issued
	pub fn currency(&self) -> crate::lightning_invoice::Currency {
		let mut ret = self.inner.currency();
		crate::lightning_invoice::Currency::from_native(&ret)
	}
	/// Returns the amount if specified in the invoice as millisatoshis.
	pub fn amount_milli_satoshis(&self) -> Option<u64> {
		let mut ret = self.inner.amount_milli_satoshis();
		ret.map(|inner_ret| inner_ret)
	}
}

/// Represents the description of an invoice which has to be either a directly included string or
/// a hash of a description provided out of band.
#[derive(Clone, uniffi::Enum)]
pub enum Bolt11InvoiceDescription {
	/// Description of what the invoice is for
	Direct(std::sync::Arc<crate::lightning_invoice::Description>),
	/// Hash of the description of what the invoice is for
	Hash(std::sync::Arc<crate::lightning_invoice::Sha256>),
}
impl Bolt11InvoiceDescription {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::Bolt11InvoiceDescription) -> Self {
		match native {
			lightning_invoice::Bolt11InvoiceDescription::Direct(orig_a, ..) => Bolt11InvoiceDescription::Direct(std::sync::Arc::new(crate::lightning_invoice::Description { inner: Clone::clone(orig_a) })),
			lightning_invoice::Bolt11InvoiceDescription::Hash(orig_a, ..) => Bolt11InvoiceDescription::Hash(std::sync::Arc::new(crate::lightning_invoice::Sha256 { inner: Clone::clone(orig_a) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Bolt11InvoiceDescription are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_invoice::Bolt11InvoiceDescription {
		match self {
			Bolt11InvoiceDescription::Direct(orig_a) => lightning_invoice::Bolt11InvoiceDescription::Direct(Clone::clone(&orig_a.inner)),
			Bolt11InvoiceDescription::Hash(orig_a) => lightning_invoice::Bolt11InvoiceDescription::Hash(Clone::clone(&orig_a.inner)),
		}
	}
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
#[uniffi::export]
impl SignedRawBolt11Invoice {
	/// The [`RawBolt11Invoice`] which was signed.
	pub fn raw_invoice(&self) -> std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice> {
		let mut ret = self.inner.raw_invoice();
		std::sync::Arc::new(crate::lightning_invoice::RawBolt11Invoice { inner: Clone::clone(ret) })
	}
	/// The hash of the [`RawBolt11Invoice`] that was signed.
	pub fn signable_hash(&self) -> Vec<u8> {
		let mut ret = self.inner.signable_hash();
		ret.to_vec()
	}
	/// Signature for the invoice.
	pub fn signature(&self) -> std::sync::Arc<crate::lightning_invoice::Bolt11InvoiceSignature> {
		let mut ret = self.inner.signature();
		std::sync::Arc::new(crate::lightning_invoice::Bolt11InvoiceSignature { inner: Clone::clone(ret) })
	}
	/// Recovers the public key used for signing the invoice from the recoverable signature.
	pub fn recover_payee_pub_key(&self) -> Result<std::sync::Arc<crate::lightning_invoice::PayeePubKey>, crate::LdkError> {
		let mut ret = self.inner.recover_payee_pub_key();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning_invoice::PayeePubKey { inner: res })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Checks if the signature is valid for the included payee public key or if none exists if it's
	/// possible to recover the public key from the signature.
	pub fn check_signature(&self) -> bool {
		let mut ret = self.inner.check_signature();
		ret
	}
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
	/// Calculate the hash of the encoded `RawBolt11Invoice` which should be signed.
	pub fn signable_hash(&self) -> Vec<u8> {
		let mut ret = self.inner.signable_hash();
		ret.to_vec()
	}
	/// Returns `None` if no amount is set or on overflow.
	pub fn amount_pico_btc(&self) -> Option<u64> {
		let mut ret = self.inner.amount_pico_btc();
		ret.map(|inner_ret| inner_ret)
	}
	pub fn currency(&self) -> crate::lightning_invoice::Currency {
		let mut ret = self.inner.currency();
		crate::lightning_invoice::Currency::from_native(&ret)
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
#[uniffi::export]
impl PositiveTimestamp {
	/// Creates a `PositiveTimestamp` from a Unix timestamp in the range `0..=MAX_TIMESTAMP`.
	///
	/// Otherwise, returns a [`CreationError::TimestampOutOfBounds`].
	#[uniffi::constructor]
	pub fn from_unix_timestamp(unix_seconds: u64) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_invoice::PositiveTimestamp>::from_unix_timestamp(unix_seconds);
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Creates a `PositiveTimestamp` from a [`SystemTime`] with a corresponding Unix timestamp in
	/// the range `0..=MAX_TIMESTAMP`.
	///
	/// Note that the subsecond part is dropped as it is not representable in BOLT 11 invoices.
	///
	/// Otherwise, returns a [`CreationError::TimestampOutOfBounds`].
	#[uniffi::constructor]
	pub fn from_system_time(time: std::time::SystemTime) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_invoice::PositiveTimestamp>::from_system_time(time);
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Creates a `PositiveTimestamp` from a [`Duration`] since the Unix epoch in the range
	/// `0..=MAX_TIMESTAMP`.
	///
	/// Note that the subsecond part is dropped as it is not representable in BOLT 11 invoices.
	///
	/// Otherwise, returns a [`CreationError::TimestampOutOfBounds`].
	#[uniffi::constructor]
	pub fn from_duration_since_epoch(duration: std::time::Duration) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_invoice::PositiveTimestamp>::from_duration_since_epoch(duration);
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the Unix timestamp representing the stored time
	pub fn as_unix_timestamp(&self) -> u64 {
		let mut ret = self.inner.as_unix_timestamp();
		ret
	}
	/// Returns the duration of the stored time since the Unix epoch
	pub fn as_duration_since_epoch(&self) -> std::time::Duration {
		let mut ret = self.inner.as_duration_since_epoch();
		ret
	}
	/// Returns the [`SystemTime`] representing the stored time
	pub fn as_time(&self) -> std::time::SystemTime {
		let mut ret = self.inner.as_time();
		ret
	}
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
#[uniffi::export]
impl Sha256 {
	/// Constructs a new [`Sha256`] from the given bytes, which are assumed to be the output of a
	/// single sha256 hash.
	#[uniffi::constructor]
	pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_invoice::Sha256>::from_bytes(&(bytes.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?));
		Ok(Self { inner: ret })
	}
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
#[uniffi::export]
impl Description {
	/// Creates a new `Description` if `description` is at most 1023 * 5 bits (i.e., 639 bytes)
	/// long, and returns [`CreationError::DescriptionTooLong`] otherwise.
	///
	/// Please note that single characters may use more than one byte due to UTF8 encoding.
	#[uniffi::constructor]
	pub fn new(description: String) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_invoice::Description>::new(description);
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Creates an empty `Description`.
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_invoice::Description>::empty();
		Self { inner: ret }
	}
	/// Get a reference to the underlying description [`UntrustedString`]
	pub fn as_inner(&self) -> std::sync::Arc<crate::lightning_types::string::UntrustedString> {
		let mut ret = self.inner.as_inner();
		std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: Clone::clone(ret) })
	}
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
#[uniffi::export]
impl ExpiryTime {
	/// Construct an `ExpiryTime` from seconds.
	#[uniffi::constructor]
	pub fn from_seconds(seconds: u64) -> Self {
		let mut ret = <lightning_invoice::ExpiryTime>::from_seconds(seconds);
		Self { inner: ret }
	}
	/// Construct an `ExpiryTime` from a [`Duration`], dropping the sub-second part.
	#[uniffi::constructor]
	pub fn from_duration(duration: std::time::Duration) -> Self {
		let mut ret = <lightning_invoice::ExpiryTime>::from_duration(duration);
		Self { inner: ret }
	}
	/// Returns the expiry time in seconds
	pub fn as_seconds(&self) -> u64 {
		let mut ret = self.inner.as_seconds();
		ret
	}
	/// Returns a reference to the underlying [`Duration`] (=expiry time)
	pub fn as_duration(&self) -> std::time::Duration {
		let mut ret = self.inner.as_duration();
		*ret
	}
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
#[uniffi::export]
impl Bolt11InvoiceSignature {
	/// Constructs a new Bolt11InvoiceSignature given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::ecdsa::RecoverableSignature) -> Self {
		Self { inner: lightning_invoice::Bolt11InvoiceSignature(
			a_arg,
		) }
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::ecdsa::RecoverableSignature {
		let inner_val = &self.inner.0;
		Clone::clone(inner_val)
	}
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
#[uniffi::export]
impl PrivateRoute {
	/// Creates a new (partial) route from a list of hops
	#[uniffi::constructor]
	pub fn new(hops: std::sync::Arc<crate::lightning_types::routing::RouteHint>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning_invoice::PrivateRoute>::new(Clone::clone(&hops.inner));
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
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
