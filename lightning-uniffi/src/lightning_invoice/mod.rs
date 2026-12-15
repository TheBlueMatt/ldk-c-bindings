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
#[uniffi::export(Debug, Display, Eq)]
pub struct Bolt11ParseError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::Bolt11ParseError>,
}
impl core::fmt::Debug for Bolt11ParseError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Bolt11ParseError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Bolt11ParseError {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl Bolt11ParseError {
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning_invoice::Bolt11ParseError::Bech32Error(..) => "Bech32Error".to_owned(),
			lightning_invoice::Bolt11ParseError::ParseAmountError(..) => "ParseAmountError".to_owned(),
			lightning_invoice::Bolt11ParseError::MalformedSignature(..) => "MalformedSignature".to_owned(),
			lightning_invoice::Bolt11ParseError::BadPrefix => "BadPrefix".to_owned(),
			lightning_invoice::Bolt11ParseError::UnknownCurrency => "UnknownCurrency".to_owned(),
			lightning_invoice::Bolt11ParseError::UnknownSiPrefix => "UnknownSiPrefix".to_owned(),
			lightning_invoice::Bolt11ParseError::MalformedHRP => "MalformedHRP".to_owned(),
			lightning_invoice::Bolt11ParseError::TooShortDataPart => "TooShortDataPart".to_owned(),
			lightning_invoice::Bolt11ParseError::UnexpectedEndOfTaggedFields => "UnexpectedEndOfTaggedFields".to_owned(),
			lightning_invoice::Bolt11ParseError::DescriptionDecodeError(..) => "DescriptionDecodeError".to_owned(),
			lightning_invoice::Bolt11ParseError::PaddingError => "PaddingError".to_owned(),
			lightning_invoice::Bolt11ParseError::IntegerOverflowError => "IntegerOverflowError".to_owned(),
			lightning_invoice::Bolt11ParseError::InvalidSegWitProgramLength => "InvalidSegWitProgramLength".to_owned(),
			lightning_invoice::Bolt11ParseError::InvalidPubKeyHashLength => "InvalidPubKeyHashLength".to_owned(),
			lightning_invoice::Bolt11ParseError::InvalidScriptHashLength => "InvalidScriptHashLength".to_owned(),
			lightning_invoice::Bolt11ParseError::InvalidSliceLength(..) => "InvalidSliceLength".to_owned(),
			lightning_invoice::Bolt11ParseError::Skip => "Skip".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the a of a MalformedSignature, or None for other variants
	pub fn malformed_signature_a(&self) -> Option<crate::Secp256k1Error> {
		if let lightning_invoice::Bolt11ParseError::MalformedSignature(a, ..) = &*self.inner.read().unwrap() {
			Some(crate::Secp256k1Error::from_native(a))
		} else { None }
	}
	/// Returns the a of a InvalidSliceLength, or None for other variants
	pub fn invalid_slice_length_a(&self) -> Option<u64> {
		if let lightning_invoice::Bolt11ParseError::InvalidSliceLength(a, ..) = &*self.inner.read().unwrap() {
			Some((*a) as u64)
		} else { None }
	}
	/// Returns the b of a InvalidSliceLength, or None for other variants
	pub fn invalid_slice_length_b(&self) -> Option<u64> {
		if let lightning_invoice::Bolt11ParseError::InvalidSliceLength(_, b, ..) = &*self.inner.read().unwrap() {
			Some((*b) as u64)
		} else { None }
	}
	/// Returns the c of a InvalidSliceLength, or None for other variants
	pub fn invalid_slice_length_c(&self) -> Option<String> {
		if let lightning_invoice::Bolt11ParseError::InvalidSliceLength(_, _, c, ..) = &*self.inner.read().unwrap() {
			Some((*c).to_owned())
		} else { None }
	}
	/// Creates a copy of this Bolt11ParseError: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
// (Exported as functions below)
impl Bolt11ParseError {
	/// Constructs a Bolt11ParseError from a Secp256k1Error
	pub fn from_secp256k1_error(value: crate::Secp256k1Error) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::from(<bitcoin::secp256k1::Error>::from(value.into_native()))) }
	}
	/// Constructs a new MalformedSignature-variant Bolt11ParseError
	pub fn malformed_signature(a_arg: crate::Secp256k1Error) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::MalformedSignature(
			<bitcoin::secp256k1::Error>::from(a_arg.into_native()),
		)) }
	}
	/// Constructs a new BadPrefix-variant Bolt11ParseError
	pub fn bad_prefix() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::BadPrefix) }
	}
	/// Constructs a new UnknownCurrency-variant Bolt11ParseError
	pub fn unknown_currency() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::UnknownCurrency) }
	}
	/// Constructs a new UnknownSiPrefix-variant Bolt11ParseError
	pub fn unknown_si_prefix() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::UnknownSiPrefix) }
	}
	/// Constructs a new MalformedHRP-variant Bolt11ParseError
	pub fn malformed_hrp() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::MalformedHRP) }
	}
	/// Constructs a new TooShortDataPart-variant Bolt11ParseError
	pub fn too_short_data_part() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::TooShortDataPart) }
	}
	/// Constructs a new UnexpectedEndOfTaggedFields-variant Bolt11ParseError
	pub fn unexpected_end_of_tagged_fields() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::UnexpectedEndOfTaggedFields) }
	}
	/// Constructs a new PaddingError-variant Bolt11ParseError
	pub fn padding_error() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::PaddingError) }
	}
	/// Constructs a new IntegerOverflowError-variant Bolt11ParseError
	pub fn integer_overflow_error() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::IntegerOverflowError) }
	}
	/// Constructs a new InvalidSegWitProgramLength-variant Bolt11ParseError
	pub fn invalid_seg_wit_program_length() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::InvalidSegWitProgramLength) }
	}
	/// Constructs a new InvalidPubKeyHashLength-variant Bolt11ParseError
	pub fn invalid_pub_key_hash_length() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::InvalidPubKeyHashLength) }
	}
	/// Constructs a new InvalidScriptHashLength-variant Bolt11ParseError
	pub fn invalid_script_hash_length() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::InvalidScriptHashLength) }
	}
	/// Constructs a new InvalidSliceLength-variant Bolt11ParseError
	pub fn invalid_slice_length(a_arg: u64, b_arg: u64, c_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::InvalidSliceLength(
			a_arg as usize,
			b_arg as usize,
			crate::intern_static_str(c_arg),
		)) }
	}
	/// Constructs a new Skip-variant Bolt11ParseError
	pub fn skip() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11ParseError::Skip) }
	}
}

/// Constructs a Bolt11ParseError from a Secp256k1Error
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_from_secp256k1_error(value: crate::Secp256k1Error) -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::from_secp256k1_error(value))
}

/// Constructs a new MalformedSignature-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_malformed_signature(a_arg: crate::Secp256k1Error) -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::malformed_signature(a_arg))
}

/// Constructs a new BadPrefix-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_bad_prefix() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::bad_prefix())
}

/// Constructs a new UnknownCurrency-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_unknown_currency() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::unknown_currency())
}

/// Constructs a new UnknownSiPrefix-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_unknown_si_prefix() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::unknown_si_prefix())
}

/// Constructs a new MalformedHRP-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_malformed_hrp() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::malformed_hrp())
}

/// Constructs a new TooShortDataPart-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_too_short_data_part() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::too_short_data_part())
}

/// Constructs a new UnexpectedEndOfTaggedFields-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_unexpected_end_of_tagged_fields() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::unexpected_end_of_tagged_fields())
}

/// Constructs a new PaddingError-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_padding_error() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::padding_error())
}

/// Constructs a new IntegerOverflowError-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_integer_overflow_error() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::integer_overflow_error())
}

/// Constructs a new InvalidSegWitProgramLength-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_invalid_seg_wit_program_length() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::invalid_seg_wit_program_length())
}

/// Constructs a new InvalidPubKeyHashLength-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_invalid_pub_key_hash_length() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::invalid_pub_key_hash_length())
}

/// Constructs a new InvalidScriptHashLength-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_invalid_script_hash_length() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::invalid_script_hash_length())
}

/// Constructs a new InvalidSliceLength-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_invalid_slice_length(a_arg: u64, b_arg: u64, c_arg: String) -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::invalid_slice_length(a_arg, b_arg, c_arg))
}

/// Constructs a new Skip-variant Bolt11ParseError
///
/// (A constructor of Bolt11ParseError, exported as a function: an object which is raised as an error cannot
/// have named constructors in every target language.)
#[uniffi::export]
pub fn bolt11_parse_error_skip() -> std::sync::Arc<Bolt11ParseError> {
	std::sync::Arc::new(Bolt11ParseError::skip())
}

/// Indicates that something went wrong while parsing or validating the invoice. Parsing errors
/// should be mostly seen as opaque and are only there for debugging reasons. Semantic errors
/// like wrong signatures, missing fields etc. could mean that someone tampered with the invoice.
#[derive(Clone, uniffi::Error)]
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
			lightning_invoice::ParseOrSemanticError::ParseError(orig_a, ..) => ParseOrSemanticError::ParseError(std::sync::Arc::new(crate::lightning_invoice::Bolt11ParseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::ParseOrSemanticError::SemanticError(orig_a, ..) => ParseOrSemanticError::SemanticError(crate::lightning_invoice::Bolt11SemanticError::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ParseOrSemanticError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_invoice::ParseOrSemanticError {
		match self {
			ParseOrSemanticError::ParseError(orig_a) => lightning_invoice::ParseOrSemanticError::ParseError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			ParseOrSemanticError::SemanticError(orig_a) => lightning_invoice::ParseOrSemanticError::SemanticError(orig_a.into_native()),
		}
	}
}
impl core::fmt::Display for ParseOrSemanticError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl core::fmt::Debug for ParseOrSemanticError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for ParseOrSemanticError {}

/// Constructs a ParseOrSemanticError from a Bolt11ParseError
#[uniffi::export]
pub fn parse_or_semantic_error_from_bolt11_parse_error(value: std::sync::Arc<crate::lightning_invoice::Bolt11ParseError>) -> crate::lightning_invoice::ParseOrSemanticError {
	crate::lightning_invoice::ParseOrSemanticError::from_native(&lightning_invoice::ParseOrSemanticError::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) }))
}

/// Constructs a ParseOrSemanticError from a Bolt11SemanticError
#[uniffi::export]
pub fn parse_or_semantic_error_from_bolt11_semantic_error(value: crate::lightning_invoice::Bolt11SemanticError) -> crate::lightning_invoice::ParseOrSemanticError {
	crate::lightning_invoice::ParseOrSemanticError::from_native(&lightning_invoice::ParseOrSemanticError::from(value.into_native()))
}

/// Get the string representation of a ParseOrSemanticError
#[uniffi::export]
pub fn parse_or_semantic_error_to_str(obj: crate::lightning_invoice::ParseOrSemanticError) -> String {
	format!("{}", obj.into_native())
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
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Bolt11Invoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::Bolt11Invoice>,
}
impl core::fmt::Debug for Bolt11Invoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Bolt11Invoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Bolt11Invoice {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Bolt11Invoice {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Bolt11Invoice {
	/// Serialize the Bolt11Invoice object into a byte array which can be read by Bolt11Invoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt11Invoice from a byte array, created by Bolt11Invoice::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_invoice::Bolt11Invoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Parse a Bolt11Invoice from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, crate::lightning_invoice::ParseOrSemanticError> {
		match <lightning_invoice::Bolt11Invoice as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_invoice::ParseOrSemanticError::from_native(&e)),
		}
	}
	/// Creates a copy of this Bolt11Invoice: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The hash of the [`RawBolt11Invoice`] that was signed.
	pub fn signable_hash(&self) -> crate::custom_types::Bytes32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signable_hash();
		crate::custom_types::Bytes32(ret)
	}
	/// Transform the `Bolt11Invoice` into its unchecked version.
	pub fn into_signed_raw(&self) -> std::sync::Arc<crate::lightning_invoice::SignedRawBolt11Invoice> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_signed_raw();
		std::sync::Arc::new(crate::lightning_invoice::SignedRawBolt11Invoice { inner: std::sync::RwLock::new(ret) })
	}
	/// Check that the invoice is signed correctly
	pub fn check_signature(&self) -> Result<(), crate::lightning_invoice::Bolt11SemanticError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.check_signature();
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning_invoice::Bolt11SemanticError::from_native(&e)),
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
	pub fn from_signed(signed_invoice: std::sync::Arc<crate::lightning_invoice::SignedRawBolt11Invoice>) -> Result<Self, crate::lightning_invoice::Bolt11SemanticError> {
		let mut ret = <lightning_invoice::Bolt11Invoice>::from_signed({ let inner_lock = signed_invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_invoice::Bolt11SemanticError::from_native(&e)),
		}
	}
	/// Returns the `Bolt11Invoice`'s timestamp (should equal its creation time)
	pub fn timestamp(&self) -> std::time::SystemTime {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.timestamp();
		ret
	}
	/// Returns the `Bolt11Invoice`'s timestamp as a duration since the Unix epoch
	pub fn duration_since_epoch(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.duration_since_epoch();
		ret
	}
	/// Returns the hash to which we will receive the preimage on completion of the payment
	pub fn payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_hash();
		ret
	}
	/// Return the description or a hash of it for longer ones
	pub fn description(&self) -> crate::lightning_invoice::Bolt11InvoiceDescriptionRef {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		crate::lightning_invoice::Bolt11InvoiceDescriptionRef::from_native(&ret)
	}
	/// Get the payee's public key if one was included in the invoice
	pub fn payee_pub_key(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payee_pub_key();
		ret.map(|inner_val| Clone::clone(inner_val))
	}
	/// Get the payment secret if one was included in the invoice
	pub fn payment_secret(&self) -> lightning_types::payment::PaymentSecret {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_secret();
		Clone::clone(ret)
	}
	/// Get the payment metadata blob if one was included in the invoice
	pub fn payment_metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// Get the invoice features if they were included in the invoice
	///
	/// The returned value is a copy: changing it does not change this Bolt11Invoice.
	pub fn features(&self) -> Option<std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.features();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::Bolt11InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Get the invoice's payee public key.
	///
	/// This uses the explicitly included payee public key, if present, otherwise it recovers the
	/// payee public key from the signature. Prefer [`Self::get_payee_pub_key`] for clarity.
	pub fn recover_payee_pub_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.recover_payee_pub_key();
		ret
	}
	/// Get the invoice's payee public key, preferring an explicitly included payee public key and
	/// falling back to recovering the key from the signature.
	pub fn get_payee_pub_key(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_payee_pub_key();
		ret
	}
	/// Returns the Duration since the Unix epoch at which the invoice expires.
	/// Returning None if overflow occurred.
	pub fn expires_at(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expires_at();
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns the invoice's expiry time, if present, otherwise [`DEFAULT_EXPIRY_TIME`].
	pub fn expiry_time(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expiry_time();
		ret
	}
	/// Returns whether the invoice has expired.
	pub fn is_expired(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired();
		ret
	}
	/// Returns the Duration remaining until the invoice expires.
	pub fn duration_until_expiry(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.duration_until_expiry();
		ret
	}
	/// Returns the Duration remaining until the invoice expires given the current time.
	/// `time` is the timestamp as a duration since the Unix epoch.
	pub fn expiration_remaining_from_epoch(&self, time: std::time::Duration) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expiration_remaining_from_epoch(time);
		ret
	}
	/// Returns whether the expiry time would pass at the given point in time.
	/// `at_time` is the timestamp as a duration since the Unix epoch.
	pub fn would_expire(&self, at_time: std::time::Duration) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.would_expire(at_time);
		ret
	}
	/// Returns the invoice's `min_final_cltv_expiry_delta` time, if present, otherwise
	/// [`DEFAULT_MIN_FINAL_CLTV_EXPIRY_DELTA`].
	pub fn min_final_cltv_expiry_delta(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.min_final_cltv_expiry_delta();
		ret
	}
	/// Returns a list of all fallback addresses
	pub fn fallbacks(&self) -> Vec<crate::lightning_invoice::Fallback> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fallbacks();
		ret.into_iter().map(|inner_ret| crate::lightning_invoice::Fallback::from_native(inner_ret)).collect()
	}
	/// Returns a list of all fallback addresses as [`Address`]es
	pub fn fallback_addresses(&self) -> Vec<bitcoin::Address> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fallback_addresses();
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns a list of all routes included in the invoice
	///
	/// The returned value is a copy: changing it does not change this Bolt11Invoice.
	pub fn private_routes(&self) -> Vec<std::sync::Arc<crate::lightning_invoice::PrivateRoute>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.private_routes();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning_invoice::PrivateRoute { inner: std::sync::RwLock::new(Clone::clone(inner_ret)) })).collect()
	}
	/// Returns a list of all routes included in the invoice as the underlying hints
	pub fn route_hints(&self) -> Vec<std::sync::Arc<crate::lightning_types::routing::RouteHint>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.route_hints();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning_types::routing::RouteHint { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Returns the currency for which the invoice was issued
	pub fn currency(&self) -> crate::lightning_invoice::Currency {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.currency();
		crate::lightning_invoice::Currency::from_native(&ret)
	}
	/// Returns the network for which the invoice was issued
	///
	/// **Caution**: On Testnet4, this method will return [`Network::Testnet`]` rather than
	/// [`Network::Testnet4`].
	pub fn network(&self) -> bitcoin::network::Network {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.network();
		ret
	}
	/// Returns whether the invoice is for the given network.
	///
	/// Unlike comparing against [`Self::network`], this correctly handles networks which share a
	/// [`Currency`], such as [`Network::Testnet`] and [`Network::Testnet4`].
	pub fn is_valid_for_network(&self, network: bitcoin::network::Network) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_valid_for_network(network);
		ret
	}
	/// Returns the amount if specified in the invoice as millisatoshis.
	pub fn amount_milli_satoshis(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_milli_satoshis();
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
			lightning_invoice::Bolt11InvoiceDescription::Direct(orig_a, ..) => Bolt11InvoiceDescription::Direct(std::sync::Arc::new(crate::lightning_invoice::Description { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::Bolt11InvoiceDescription::Hash(orig_a, ..) => Bolt11InvoiceDescription::Hash(std::sync::Arc::new(crate::lightning_invoice::Sha256 { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Bolt11InvoiceDescription are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_invoice::Bolt11InvoiceDescription {
		match self {
			Bolt11InvoiceDescription::Direct(orig_a) => lightning_invoice::Bolt11InvoiceDescription::Direct({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Bolt11InvoiceDescription::Hash(orig_a) => lightning_invoice::Bolt11InvoiceDescription::Hash({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Get the string representation of a Bolt11InvoiceDescription
#[uniffi::export]
pub fn bolt11_invoice_description_to_str(obj: crate::lightning_invoice::Bolt11InvoiceDescription) -> String {
	format!("{}", obj.into_native())
}

/// Represents the description of an invoice which has to be either a directly included string or
/// a hash of a description provided out of band.
#[derive(Clone, uniffi::Enum)]
pub enum Bolt11InvoiceDescriptionRef {
	/// Reference to the directly supplied description in the invoice
	Direct(std::sync::Arc<crate::lightning_invoice::Description>),
	/// Reference to the description's hash included in the invoice
	Hash(std::sync::Arc<crate::lightning_invoice::Sha256>),
}
impl Bolt11InvoiceDescriptionRef {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::Bolt11InvoiceDescriptionRef) -> Self {
		match native {
			lightning_invoice::Bolt11InvoiceDescriptionRef::Direct(orig_a, ..) => Bolt11InvoiceDescriptionRef::Direct(std::sync::Arc::new(crate::lightning_invoice::Description { inner: std::sync::RwLock::new(Clone::clone((*orig_a))) })),
			lightning_invoice::Bolt11InvoiceDescriptionRef::Hash(orig_a, ..) => Bolt11InvoiceDescriptionRef::Hash(std::sync::Arc::new(crate::lightning_invoice::Sha256 { inner: std::sync::RwLock::new(Clone::clone((*orig_a))) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Bolt11InvoiceDescriptionRef are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native_owned(self) -> Bolt11InvoiceDescriptionRefOwned {
		match self {
			Bolt11InvoiceDescriptionRef::Direct(orig_a) => Bolt11InvoiceDescriptionRefOwned::Direct({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Bolt11InvoiceDescriptionRef::Hash(orig_a) => Bolt11InvoiceDescriptionRefOwned::Hash({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}
/// The owned form of Bolt11InvoiceDescriptionRef, from which the native enum (which holds references) is borrowed
pub(crate) enum Bolt11InvoiceDescriptionRefOwned {
	Direct(lightning_invoice::Description),
	Hash(lightning_invoice::Sha256),
}
impl Bolt11InvoiceDescriptionRefOwned {
	#[allow(unused)]
	pub(crate) fn as_native(&self) -> lightning_invoice::Bolt11InvoiceDescriptionRef<'_> {
		match self {
			Bolt11InvoiceDescriptionRefOwned::Direct(orig_a) => lightning_invoice::Bolt11InvoiceDescriptionRef::Direct(orig_a),
			Bolt11InvoiceDescriptionRefOwned::Hash(orig_a) => lightning_invoice::Bolt11InvoiceDescriptionRef::Hash(orig_a),
		}
	}
}

/// Get the string representation of a Bolt11InvoiceDescriptionRef
#[uniffi::export]
pub fn bolt11_invoice_description_ref_to_str(obj: crate::lightning_invoice::Bolt11InvoiceDescriptionRef) -> String {
	let owned_obj = obj.into_native_owned();
	format!("{}", owned_obj.as_native())
}

/// Represents a signed [`RawBolt11Invoice`] with cached hash. The signature is not checked and may be
/// invalid.
///
/// # Invariants
/// The hash has to be either from the deserialized invoice or from the serialized [`RawBolt11Invoice`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct SignedRawBolt11Invoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::SignedRawBolt11Invoice>,
}
impl core::fmt::Debug for SignedRawBolt11Invoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for SignedRawBolt11Invoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SignedRawBolt11Invoice {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for SignedRawBolt11Invoice {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl SignedRawBolt11Invoice {
	/// Parse a SignedRawBolt11Invoice from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, std::sync::Arc<crate::lightning_invoice::Bolt11ParseError>> {
		match <lightning_invoice::SignedRawBolt11Invoice as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning_invoice::Bolt11ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// Creates a copy of this SignedRawBolt11Invoice: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Disassembles the `SignedRawBolt11Invoice` into its three parts:
	///  1. raw invoice
	///  2. hash of the raw invoice
	///  3. signature
	pub fn into_parts(&self) -> crate::tuples::TupleRawBolt11InvoiceBytesBolt11InvoiceSignature {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_parts();
		{ let (orig_a, orig_b, orig_c) = ret; crate::tuples::TupleRawBolt11InvoiceBytesBolt11InvoiceSignature { a: std::sync::Arc::new(crate::lightning_invoice::RawBolt11Invoice { inner: std::sync::RwLock::new(orig_a) }), b: crate::custom_types::Bytes32(orig_b), c: std::sync::Arc::new(crate::lightning_invoice::Bolt11InvoiceSignature { inner: std::sync::RwLock::new(orig_c) }), } }
	}
	/// The [`RawBolt11Invoice`] which was signed.
	///
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	pub fn raw_invoice(&self) -> std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.raw_invoice();
		std::sync::Arc::new(crate::lightning_invoice::RawBolt11Invoice { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The hash of the [`RawBolt11Invoice`] that was signed.
	pub fn signable_hash(&self) -> crate::custom_types::Bytes32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signable_hash();
		crate::custom_types::Bytes32(*ret)
	}
	/// Signature for the invoice.
	///
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	pub fn signature(&self) -> std::sync::Arc<crate::lightning_invoice::Bolt11InvoiceSignature> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signature();
		std::sync::Arc::new(crate::lightning_invoice::Bolt11InvoiceSignature { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Recovers the public key used for signing the invoice from the recoverable signature.
	pub fn recover_payee_pub_key(&self) -> Result<std::sync::Arc<crate::lightning_invoice::PayeePubKey>, crate::Secp256k1Error> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.recover_payee_pub_key();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning_invoice::PayeePubKey { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::Secp256k1Error::from_native(&e)),
		}
	}
	/// Checks if the signature is valid for the included payee public key or if none exists if it's
	/// possible to recover the public key from the signature.
	pub fn check_signature(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.check_signature();
		ret
	}
	/// The `RawBolt11Invoice` which this SignedRawBolt11Invoice dereferences to (the native type's `Deref`
	/// implementation).
	///
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	pub fn as_raw_bolt11_invoice(&self) -> std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning_invoice::SignedRawBolt11Invoice as core::ops::Deref>::deref(&*this_guard);
		std::sync::Arc::new(crate::lightning_invoice::RawBolt11Invoice { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_hash();
		ret.map(|inner_val| Clone::clone(inner_val))
	}
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn description(&self) -> Option<std::sync::Arc<crate::lightning_invoice::Description>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::Description { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn payee_pub_key(&self) -> Option<std::sync::Arc<crate::lightning_invoice::PayeePubKey>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payee_pub_key();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::PayeePubKey { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn description_hash(&self) -> Option<std::sync::Arc<crate::lightning_invoice::Sha256>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description_hash();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::Sha256 { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn expiry_time(&self) -> Option<std::sync::Arc<crate::lightning_invoice::ExpiryTime>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expiry_time();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::ExpiryTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn min_final_cltv_expiry_delta(&self) -> Option<std::sync::Arc<crate::lightning_invoice::MinFinalCltvExpiryDelta>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.min_final_cltv_expiry_delta();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::MinFinalCltvExpiryDelta { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn payment_secret(&self) -> Option<lightning_types::payment::PaymentSecret> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_secret();
		ret.map(|inner_val| Clone::clone(inner_val))
	}
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn payment_metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn features(&self) -> Option<std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.features();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::Bolt11InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn fallbacks(&self) -> Vec<crate::lightning_invoice::Fallback> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fallbacks();
		ret.into_iter().map(|inner_ret| crate::lightning_invoice::Fallback::from_native(inner_ret)).collect()
	}
	/// The returned value is a copy: changing it does not change this SignedRawBolt11Invoice.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn private_routes(&self) -> Vec<std::sync::Arc<crate::lightning_invoice::PrivateRoute>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.private_routes();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning_invoice::PrivateRoute { inner: std::sync::RwLock::new(Clone::clone(inner_ret)) })).collect()
	}
	/// Returns `None` if no amount is set or on overflow.
	///
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn amount_pico_btc(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_pico_btc();
		ret.map(|inner_ret| inner_ret)
	}
	/// (A method of `RawBolt11Invoice`, which this SignedRawBolt11Invoice dereferences to.)
	pub fn currency(&self) -> crate::lightning_invoice::Currency {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.currency();
		crate::lightning_invoice::Currency::from_native(&ret)
	}
}

/// Represents an syntactically correct [`Bolt11Invoice`] for a payment on the lightning network,
/// but without the signature information.
/// Decoding and encoding should not lead to information loss but may lead to different hashes.
///
/// For methods without docs see the corresponding methods in [`Bolt11Invoice`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RawBolt11Invoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::RawBolt11Invoice>,
}
impl core::fmt::Debug for RawBolt11Invoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RawBolt11Invoice {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RawBolt11Invoice {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RawBolt11Invoice {
	/// Constructs a new RawBolt11Invoice given each field
	#[uniffi::constructor]
	pub fn new(hrp_arg: std::sync::Arc<crate::lightning_invoice::RawHrp>, data_arg: std::sync::Arc<crate::lightning_invoice::RawDataPart>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::RawBolt11Invoice {
			hrp: { let inner_lock = hrp_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			data: { let inner_lock = data_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// human readable part
	///
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice. To change this
	/// RawBolt11Invoice, pass the changed value to `set_hrp`.
	pub fn get_hrp(&self) -> std::sync::Arc<crate::lightning_invoice::RawHrp> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hrp;
		std::sync::Arc::new(crate::lightning_invoice::RawHrp { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// human readable part
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RawBolt11Invoice.
	pub fn set_hrp(&self, val: std::sync::Arc<crate::lightning_invoice::RawHrp>) {
		self.inner.write().unwrap().hrp = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// data part
	///
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice. To change this
	/// RawBolt11Invoice, pass the changed value to `set_data`.
	pub fn get_data(&self) -> std::sync::Arc<crate::lightning_invoice::RawDataPart> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).data;
		std::sync::Arc::new(crate::lightning_invoice::RawDataPart { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// data part
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RawBolt11Invoice.
	pub fn set_data(&self, val: std::sync::Arc<crate::lightning_invoice::RawDataPart>) {
		self.inner.write().unwrap().data = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this RawBolt11Invoice: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Calculate the hash of the encoded `RawBolt11Invoice` which should be signed.
	pub fn signable_hash(&self) -> crate::custom_types::Bytes32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signable_hash();
		crate::custom_types::Bytes32(ret)
	}
	pub fn payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_hash();
		ret.map(|inner_val| Clone::clone(inner_val))
	}
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice.
	pub fn description(&self) -> Option<std::sync::Arc<crate::lightning_invoice::Description>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::Description { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice.
	pub fn payee_pub_key(&self) -> Option<std::sync::Arc<crate::lightning_invoice::PayeePubKey>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payee_pub_key();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::PayeePubKey { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice.
	pub fn description_hash(&self) -> Option<std::sync::Arc<crate::lightning_invoice::Sha256>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description_hash();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::Sha256 { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice.
	pub fn expiry_time(&self) -> Option<std::sync::Arc<crate::lightning_invoice::ExpiryTime>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.expiry_time();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::ExpiryTime { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice.
	pub fn min_final_cltv_expiry_delta(&self) -> Option<std::sync::Arc<crate::lightning_invoice::MinFinalCltvExpiryDelta>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.min_final_cltv_expiry_delta();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::MinFinalCltvExpiryDelta { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	pub fn payment_secret(&self) -> Option<lightning_types::payment::PaymentSecret> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_secret();
		ret.map(|inner_val| Clone::clone(inner_val))
	}
	pub fn payment_metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice.
	pub fn features(&self) -> Option<std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.features();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::Bolt11InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	pub fn fallbacks(&self) -> Vec<crate::lightning_invoice::Fallback> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fallbacks();
		ret.into_iter().map(|inner_ret| crate::lightning_invoice::Fallback::from_native(inner_ret)).collect()
	}
	/// The returned value is a copy: changing it does not change this RawBolt11Invoice.
	pub fn private_routes(&self) -> Vec<std::sync::Arc<crate::lightning_invoice::PrivateRoute>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.private_routes();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning_invoice::PrivateRoute { inner: std::sync::RwLock::new(Clone::clone(inner_ret)) })).collect()
	}
	/// Returns `None` if no amount is set or on overflow.
	pub fn amount_pico_btc(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_pico_btc();
		ret.map(|inner_ret| inner_ret)
	}
	pub fn currency(&self) -> crate::lightning_invoice::Currency {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.currency();
		crate::lightning_invoice::Currency::from_native(&ret)
	}
}

/// Data of the [`RawBolt11Invoice`] that is encoded in the human readable part.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct RawHrp {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::RawHrp>,
}
impl core::fmt::Debug for RawHrp {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for RawHrp {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RawHrp {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RawHrp {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RawHrp {
	/// Constructs a new RawHrp given each field
	#[uniffi::constructor]
	pub fn new(currency_arg: crate::lightning_invoice::Currency, raw_amount_arg: Option<u64>, si_prefix_arg: Option<crate::lightning_invoice::SiPrefix>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::RawHrp {
			currency: currency_arg.into_native(),
			raw_amount: raw_amount_arg.map(|inner_arg| inner_arg),
			si_prefix: si_prefix_arg.map(|inner_arg| inner_arg.into_native()),
		}) }
	}
	/// Parse a RawHrp from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, std::sync::Arc<crate::lightning_invoice::Bolt11ParseError>> {
		match <lightning_invoice::RawHrp as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning_invoice::Bolt11ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// The currency deferred from the 3rd and 4th character of the bech32 transaction
	pub fn get_currency(&self) -> crate::lightning_invoice::Currency {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).currency;
		crate::lightning_invoice::Currency::from_native(inner_val)
	}
	/// The currency deferred from the 3rd and 4th character of the bech32 transaction
	pub fn set_currency(&self, val: crate::lightning_invoice::Currency) {
		self.inner.write().unwrap().currency = val.into_native();
	}
	/// The amount that, multiplied by the SI prefix, has to be payed
	pub fn get_raw_amount(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).raw_amount;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The amount that, multiplied by the SI prefix, has to be payed
	pub fn set_raw_amount(&self, val: Option<u64>) {
		self.inner.write().unwrap().raw_amount = val.map(|inner_arg| inner_arg);
	}
	/// SI prefix that gets multiplied with the `raw_amount`
	pub fn get_si_prefix(&self) -> Option<crate::lightning_invoice::SiPrefix> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).si_prefix;
		inner_val.as_ref().map(|inner_val| crate::lightning_invoice::SiPrefix::from_native(inner_val))
	}
	/// SI prefix that gets multiplied with the `raw_amount`
	pub fn set_si_prefix(&self, val: Option<crate::lightning_invoice::SiPrefix>) {
		self.inner.write().unwrap().si_prefix = val.map(|inner_arg| inner_arg.into_native());
	}
	/// Creates a copy of this RawHrp: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Data of the [`RawBolt11Invoice`] that is encoded in the data part
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RawDataPart {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::RawDataPart>,
}
impl core::fmt::Debug for RawDataPart {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RawDataPart {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RawDataPart {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RawDataPart {
	/// Constructs a new RawDataPart given each field
	#[uniffi::constructor]
	pub fn new(timestamp_arg: std::sync::Arc<crate::lightning_invoice::PositiveTimestamp>, tagged_fields_arg: Vec<std::sync::Arc<crate::lightning_invoice::RawTaggedField>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::RawDataPart {
			timestamp: { let inner_lock = timestamp_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			tagged_fields: tagged_fields_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
		}) }
	}
	/// generation time of the invoice
	///
	/// The returned value is a copy: changing it does not change this RawDataPart. To change this
	/// RawDataPart, pass the changed value to `set_timestamp`.
	pub fn get_timestamp(&self) -> std::sync::Arc<crate::lightning_invoice::PositiveTimestamp> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).timestamp;
		std::sync::Arc::new(crate::lightning_invoice::PositiveTimestamp { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// generation time of the invoice
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RawDataPart.
	pub fn set_timestamp(&self, val: std::sync::Arc<crate::lightning_invoice::PositiveTimestamp>) {
		self.inner.write().unwrap().timestamp = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// tagged fields of the payment request
	///
	/// The returned value is a copy: changing it does not change this RawDataPart. To change this
	/// RawDataPart, pass the changed value to `set_tagged_fields`.
	pub fn get_tagged_fields(&self) -> Vec<std::sync::Arc<crate::lightning_invoice::RawTaggedField>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).tagged_fields;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning_invoice::RawTaggedField { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// tagged fields of the payment request
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RawDataPart.
	pub fn set_tagged_fields(&self, val: Vec<std::sync::Arc<crate::lightning_invoice::RawTaggedField>>) {
		self.inner.write().unwrap().tagged_fields = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// Creates a copy of this RawDataPart: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A timestamp that refers to a date after 1 January 1970.
///
/// # Invariants
///
/// The Unix timestamp representing the stored time has to be positive and no greater than
/// [`MAX_TIMESTAMP`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct PositiveTimestamp {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::PositiveTimestamp>,
}
impl core::fmt::Debug for PositiveTimestamp {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PositiveTimestamp {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for PositiveTimestamp {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl PositiveTimestamp {
	/// Creates a copy of this PositiveTimestamp: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a `PositiveTimestamp` from a Unix timestamp in the range `0..=MAX_TIMESTAMP`.
	///
	/// Otherwise, returns a [`CreationError::TimestampOutOfBounds`].
	#[uniffi::constructor]
	pub fn from_unix_timestamp(unix_seconds: u64) -> Result<Self, crate::lightning_invoice::CreationError> {
		let mut ret = <lightning_invoice::PositiveTimestamp>::from_unix_timestamp(unix_seconds);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_invoice::CreationError::from_native(&e)),
		}
	}
	/// Creates a `PositiveTimestamp` from a [`SystemTime`] with a corresponding Unix timestamp in
	/// the range `0..=MAX_TIMESTAMP`.
	///
	/// Note that the subsecond part is dropped as it is not representable in BOLT 11 invoices.
	///
	/// Otherwise, returns a [`CreationError::TimestampOutOfBounds`].
	#[uniffi::constructor]
	pub fn from_system_time(time: std::time::SystemTime) -> Result<Self, crate::lightning_invoice::CreationError> {
		let mut ret = <lightning_invoice::PositiveTimestamp>::from_system_time(time);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_invoice::CreationError::from_native(&e)),
		}
	}
	/// Creates a `PositiveTimestamp` from a [`Duration`] since the Unix epoch in the range
	/// `0..=MAX_TIMESTAMP`.
	///
	/// Note that the subsecond part is dropped as it is not representable in BOLT 11 invoices.
	///
	/// Otherwise, returns a [`CreationError::TimestampOutOfBounds`].
	#[uniffi::constructor]
	pub fn from_duration_since_epoch(duration: std::time::Duration) -> Result<Self, crate::lightning_invoice::CreationError> {
		let mut ret = <lightning_invoice::PositiveTimestamp>::from_duration_since_epoch(duration);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_invoice::CreationError::from_native(&e)),
		}
	}
	/// Returns the Unix timestamp representing the stored time
	pub fn as_unix_timestamp(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_unix_timestamp();
		ret
	}
	/// Returns the duration of the stored time since the Unix epoch
	pub fn as_duration_since_epoch(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_duration_since_epoch();
		ret
	}
	/// Returns the [`SystemTime`] representing the stored time
	pub fn as_time(&self) -> std::time::SystemTime {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_time();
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

/// Parse a SiPrefix from its string representation
#[uniffi::export]
pub fn si_prefix_from_str(s: String) -> Result<crate::lightning_invoice::SiPrefix, std::sync::Arc<crate::lightning_invoice::Bolt11ParseError>> {
	match <lightning_invoice::SiPrefix as core::str::FromStr>::from_str(&s) {
		Ok(res) => Ok(crate::lightning_invoice::SiPrefix::from_native(&res)),
		Err(e) => Err(std::sync::Arc::new(crate::lightning_invoice::Bolt11ParseError { inner: std::sync::RwLock::new(e) })),
	}
}

/// Get the string representation of a SiPrefix
#[uniffi::export]
pub fn si_prefix_to_str(obj: crate::lightning_invoice::SiPrefix) -> String {
	format!("{}", obj.into_native())
}

/// Returns the multiplier to go from a BTC value to picoBTC implied by this SiPrefix.
/// This is effectively 10^12 * the prefix multiplier
#[uniffi::export]
pub fn si_prefix_multiplier(this: crate::lightning_invoice::SiPrefix) -> u64 {
	let this_native = this.into_native();
	let mut ret = lightning_invoice::SiPrefix::multiplier(&this_native);
	ret
}

/// Returns all enum variants of `SiPrefix` sorted in descending order of their associated
/// multiplier.
#[uniffi::export]
pub fn si_prefix_values_desc() -> Vec<crate::lightning_invoice::SiPrefix> {
	let mut ret = lightning_invoice::SiPrefix::values_desc();
	ret.iter().map(|inner_val| crate::lightning_invoice::SiPrefix::from_native(inner_val)).collect()
}

/// Enum representing the crypto currencies (or networks) supported by this library
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Currency {
	/// Bitcoin mainnet
	Bitcoin,
	/// Bitcoin testnet
	///
	/// Note this will also be used for invoices on [`Network::Testnet4`].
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

/// Constructs a Currency from a Network
#[uniffi::export]
pub fn currency_from_network(value: bitcoin::network::Network) -> crate::lightning_invoice::Currency {
	crate::lightning_invoice::Currency::from_native(&lightning_invoice::Currency::from(value))
}

/// Get the string representation of a Currency
#[uniffi::export]
pub fn currency_to_str(obj: crate::lightning_invoice::Currency) -> String {
	format!("{}", obj.into_native())
}

/// Tagged field which may have an unknown tag
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RawTaggedField {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::RawTaggedField>,
}
impl core::fmt::Debug for RawTaggedField {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RawTaggedField {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RawTaggedField {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RawTaggedField {
	/// Constructs a RawTaggedField from a TaggedField
	#[uniffi::constructor]
	pub fn from_tagged_field(value: crate::lightning_invoice::TaggedField) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::RawTaggedField::from(value.into_native())) }
	}
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning_invoice::RawTaggedField::KnownSemantics(..) => "KnownSemantics".to_owned(),
			lightning_invoice::RawTaggedField::UnknownSemantics(..) => "UnknownSemantics".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the a of a KnownSemantics, or None for other variants
	///
	/// The returned value is a copy: changing it does not change this RawTaggedField.
	pub fn known_semantics_a(&self) -> Option<crate::lightning_invoice::TaggedField> {
		if let lightning_invoice::RawTaggedField::KnownSemantics(a, ..) = &*self.inner.read().unwrap() {
			Some(crate::lightning_invoice::TaggedField::from_native(a))
		} else { None }
	}
	/// Constructs a new KnownSemantics-variant RawTaggedField
	#[uniffi::constructor]
	pub fn known_semantics(a_arg: crate::lightning_invoice::TaggedField) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::RawTaggedField::KnownSemantics(
			a_arg.into_native(),
		)) }
	}
	/// Creates a copy of this RawTaggedField: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Tagged field with known tag
///
/// For descriptions of the enum values please refer to the enclosed type's docs.
#[derive(Clone, uniffi::Enum)]
pub enum TaggedField {
	///
	/// (Natively the `PaymentHash` variant: exported as `PaymentHashVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	PaymentHashVariant(lightning_types::payment::PaymentHash),
	///
	/// (Natively the `Description` variant: exported as `DescriptionVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	DescriptionVariant(std::sync::Arc<crate::lightning_invoice::Description>),
	///
	/// (Natively the `PayeePubKey` variant: exported as `PayeePubKeyVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	PayeePubKeyVariant(std::sync::Arc<crate::lightning_invoice::PayeePubKey>),
	DescriptionHash(std::sync::Arc<crate::lightning_invoice::Sha256>),
	///
	/// (Natively the `ExpiryTime` variant: exported as `ExpiryTimeVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	ExpiryTimeVariant(std::sync::Arc<crate::lightning_invoice::ExpiryTime>),
	///
	/// (Natively the `MinFinalCltvExpiryDelta` variant: exported as `MinFinalCltvExpiryDeltaVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	MinFinalCltvExpiryDeltaVariant(std::sync::Arc<crate::lightning_invoice::MinFinalCltvExpiryDelta>),
	///
	/// (Natively the `Fallback` variant: exported as `FallbackVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	FallbackVariant(crate::lightning_invoice::Fallback),
	///
	/// (Natively the `PrivateRoute` variant: exported as `PrivateRouteVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	PrivateRouteVariant(std::sync::Arc<crate::lightning_invoice::PrivateRoute>),
	///
	/// (Natively the `PaymentSecret` variant: exported as `PaymentSecretVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	PaymentSecretVariant(lightning_types::payment::PaymentSecret),
	PaymentMetadata(Vec<u8>),
	Features(std::sync::Arc<crate::lightning_types::features::Bolt11InvoiceFeatures>),
}
impl TaggedField {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::TaggedField) -> Self {
		match native {
			lightning_invoice::TaggedField::PaymentHash(orig_a, ..) => TaggedField::PaymentHashVariant(Clone::clone(orig_a)),
			lightning_invoice::TaggedField::Description(orig_a, ..) => TaggedField::DescriptionVariant(std::sync::Arc::new(crate::lightning_invoice::Description { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::TaggedField::PayeePubKey(orig_a, ..) => TaggedField::PayeePubKeyVariant(std::sync::Arc::new(crate::lightning_invoice::PayeePubKey { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::TaggedField::DescriptionHash(orig_a, ..) => TaggedField::DescriptionHash(std::sync::Arc::new(crate::lightning_invoice::Sha256 { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::TaggedField::ExpiryTime(orig_a, ..) => TaggedField::ExpiryTimeVariant(std::sync::Arc::new(crate::lightning_invoice::ExpiryTime { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::TaggedField::MinFinalCltvExpiryDelta(orig_a, ..) => TaggedField::MinFinalCltvExpiryDeltaVariant(std::sync::Arc::new(crate::lightning_invoice::MinFinalCltvExpiryDelta { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::TaggedField::Fallback(orig_a, ..) => TaggedField::FallbackVariant(crate::lightning_invoice::Fallback::from_native(orig_a)),
			lightning_invoice::TaggedField::PrivateRoute(orig_a, ..) => TaggedField::PrivateRouteVariant(std::sync::Arc::new(crate::lightning_invoice::PrivateRoute { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_invoice::TaggedField::PaymentSecret(orig_a, ..) => TaggedField::PaymentSecretVariant(Clone::clone(orig_a)),
			lightning_invoice::TaggedField::PaymentMetadata(orig_a, ..) => TaggedField::PaymentMetadata(orig_a.clone()),
			lightning_invoice::TaggedField::Features(orig_a, ..) => TaggedField::Features(std::sync::Arc::new(crate::lightning_types::features::Bolt11InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of TaggedField are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_invoice::TaggedField {
		match self {
			TaggedField::PaymentHashVariant(orig_a) => lightning_invoice::TaggedField::PaymentHash(orig_a),
			TaggedField::DescriptionVariant(orig_a) => lightning_invoice::TaggedField::Description({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			TaggedField::PayeePubKeyVariant(orig_a) => lightning_invoice::TaggedField::PayeePubKey({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			TaggedField::DescriptionHash(orig_a) => lightning_invoice::TaggedField::DescriptionHash({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			TaggedField::ExpiryTimeVariant(orig_a) => lightning_invoice::TaggedField::ExpiryTime({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			TaggedField::MinFinalCltvExpiryDeltaVariant(orig_a) => lightning_invoice::TaggedField::MinFinalCltvExpiryDelta({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			TaggedField::FallbackVariant(orig_a) => lightning_invoice::TaggedField::Fallback(orig_a.into_native()),
			TaggedField::PrivateRouteVariant(orig_a) => lightning_invoice::TaggedField::PrivateRoute({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			TaggedField::PaymentSecretVariant(orig_a) => lightning_invoice::TaggedField::PaymentSecret(orig_a),
			TaggedField::PaymentMetadata(orig_a) => lightning_invoice::TaggedField::PaymentMetadata(orig_a),
			TaggedField::Features(orig_a) => lightning_invoice::TaggedField::Features({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// SHA-256 hash
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Sha256 {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::Sha256>,
}
impl core::fmt::Debug for Sha256 {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Sha256 {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Sha256 {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Sha256 {
	/// Constructs a new Sha256 given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::hashes::sha256::Hash) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Sha256(
			a_arg,
		)) }
	}
	pub fn get_a(&self) -> bitcoin::hashes::sha256::Hash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::hashes::sha256::Hash) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this Sha256: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Constructs a new [`Sha256`] from the given bytes, which are assumed to be the output of a
	/// single sha256 hash.
	#[uniffi::constructor]
	pub fn from_bytes(bytes: crate::custom_types::Bytes32) -> Self {
		let mut ret = <lightning_invoice::Sha256>::from_bytes(&(bytes.0));
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// Description string
///
/// # Invariants
/// The description can be at most 639 __bytes__ long
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Description {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::Description>,
}
impl core::fmt::Debug for Description {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Description {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Description {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Description {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Description {
	/// Constructs a Description with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Creates a copy of this Description: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a new `Description` if `description` is at most 1023 * 5 bits (i.e., 639 bytes)
	/// long, and returns [`CreationError::DescriptionTooLong`] otherwise.
	///
	/// Please note that single characters may use more than one byte due to UTF8 encoding.
	#[uniffi::constructor]
	pub fn new(description: String) -> Result<Self, crate::lightning_invoice::CreationError> {
		let mut ret = <lightning_invoice::Description>::new(description);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_invoice::CreationError::from_native(&e)),
		}
	}
	/// Creates an empty `Description`.
	#[uniffi::constructor]
	pub fn empty() -> Self {
		let mut ret = <lightning_invoice::Description>::empty();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the underlying description [`UntrustedString`]
	pub fn into_inner(&self) -> std::sync::Arc<crate::lightning_types::string::UntrustedString> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_inner();
		std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: std::sync::RwLock::new(ret) })
	}
	/// Get a reference to the underlying description [`UntrustedString`]
	///
	/// The returned value is a copy: changing it does not change this Description.
	pub fn as_inner(&self) -> std::sync::Arc<crate::lightning_types::string::UntrustedString> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_inner();
		std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

/// Payee public key
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct PayeePubKey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::PayeePubKey>,
}
impl core::fmt::Debug for PayeePubKey {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PayeePubKey {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for PayeePubKey {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl PayeePubKey {
	/// Constructs a new PayeePubKey given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::PayeePubKey(
			a_arg,
		)) }
	}
	/// Constructs a PayeePubKey from a PublicKey
	#[uniffi::constructor]
	pub fn from_public_key(value: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::PayeePubKey::from(value)) }
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this PayeePubKey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The `PublicKey` which this PayeePubKey dereferences to (the native type's `Deref`
	/// implementation).
	pub fn as_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning_invoice::PayeePubKey as core::ops::Deref>::deref(&*this_guard);
		Clone::clone(ret)
	}
}

/// Positive duration that defines when (relatively to the timestamp) in the future the invoice
/// expires
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ExpiryTime {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::ExpiryTime>,
}
impl core::fmt::Debug for ExpiryTime {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ExpiryTime {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ExpiryTime {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ExpiryTime {
	/// Creates a copy of this ExpiryTime: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Construct an `ExpiryTime` from seconds.
	#[uniffi::constructor]
	pub fn from_seconds(seconds: u64) -> Self {
		let mut ret = <lightning_invoice::ExpiryTime>::from_seconds(seconds);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Construct an `ExpiryTime` from a [`Duration`], dropping the sub-second part.
	#[uniffi::constructor]
	pub fn from_duration(duration: std::time::Duration) -> Self {
		let mut ret = <lightning_invoice::ExpiryTime>::from_duration(duration);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the expiry time in seconds
	pub fn as_seconds(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_seconds();
		ret
	}
	/// Returns a reference to the underlying [`Duration`] (=expiry time)
	pub fn as_duration(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_duration();
		*ret
	}
}

/// `min_final_cltv_expiry_delta` to use for the last HTLC in the route
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct MinFinalCltvExpiryDelta {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::MinFinalCltvExpiryDelta>,
}
impl core::fmt::Debug for MinFinalCltvExpiryDelta {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for MinFinalCltvExpiryDelta {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for MinFinalCltvExpiryDelta {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl MinFinalCltvExpiryDelta {
	/// Constructs a new MinFinalCltvExpiryDelta given each field
	#[uniffi::constructor]
	pub fn new(a_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::MinFinalCltvExpiryDelta(
			a_arg,
		)) }
	}
	pub fn get_a(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		*inner_val
	}
	pub fn set_a(&self, val: u64) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this MinFinalCltvExpiryDelta: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Fallback address in case no LN payment is possible
#[derive(Clone, uniffi::Enum)]
pub enum Fallback {
	SegWitProgram {
		version: bitcoin::WitnessVersion,
		program: Vec<u8>,
	},
	PubKeyHash(bitcoin::PubkeyHash),
	///
	/// (Natively the `ScriptHash` variant: exported as `ScriptHashVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	ScriptHashVariant(bitcoin::ScriptHash),
}
impl Fallback {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::Fallback) -> Self {
		match native {
			lightning_invoice::Fallback::SegWitProgram { version, program, .. } => Fallback::SegWitProgram {
				version: Clone::clone(version),
				program: program.clone(),
			},
			lightning_invoice::Fallback::PubKeyHash(orig_a, ..) => Fallback::PubKeyHash(Clone::clone(orig_a)),
			lightning_invoice::Fallback::ScriptHash(orig_a, ..) => Fallback::ScriptHashVariant(Clone::clone(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Fallback are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_invoice::Fallback {
		match self {
			Fallback::SegWitProgram { version, program, } => lightning_invoice::Fallback::SegWitProgram {
				version: version,
				program: program,
			},
			Fallback::PubKeyHash(orig_a) => lightning_invoice::Fallback::PubKeyHash(orig_a),
			Fallback::ScriptHashVariant(orig_a) => lightning_invoice::Fallback::ScriptHash(orig_a),
		}
	}
}

/// Recoverable signature
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Bolt11InvoiceSignature {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::Bolt11InvoiceSignature>,
}
impl core::fmt::Debug for Bolt11InvoiceSignature {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Bolt11InvoiceSignature {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Bolt11InvoiceSignature {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Bolt11InvoiceSignature {
	/// Constructs a new Bolt11InvoiceSignature given each field
	#[uniffi::constructor]
	pub fn new(a_arg: bitcoin::secp256k1::ecdsa::RecoverableSignature) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_invoice::Bolt11InvoiceSignature(
			a_arg,
		)) }
	}
	pub fn get_a(&self) -> bitcoin::secp256k1::ecdsa::RecoverableSignature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		Clone::clone(inner_val)
	}
	pub fn set_a(&self, val: bitcoin::secp256k1::ecdsa::RecoverableSignature) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this Bolt11InvoiceSignature: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The `RecoverableSignature` which this Bolt11InvoiceSignature dereferences to (the native type's `Deref`
	/// implementation).
	pub fn as_recoverable_signature(&self) -> bitcoin::secp256k1::ecdsa::RecoverableSignature {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning_invoice::Bolt11InvoiceSignature as core::ops::Deref>::deref(&*this_guard);
		Clone::clone(ret)
	}
}

/// Private routing information
///
/// # Invariants
/// The encoded route has to be <1024 5bit characters long (<=639 bytes or <=12 hops)
///
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct PrivateRoute {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_invoice::PrivateRoute>,
}
impl core::fmt::Debug for PrivateRoute {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PrivateRoute {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for PrivateRoute {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl PrivateRoute {
	/// Creates a copy of this PrivateRoute: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a new (partial) route from a list of hops
	#[uniffi::constructor]
	pub fn new(hops: std::sync::Arc<crate::lightning_types::routing::RouteHint>) -> Result<Self, crate::lightning_invoice::CreationError> {
		let mut ret = <lightning_invoice::PrivateRoute>::new({ let inner_lock = hops.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_invoice::CreationError::from_native(&e)),
		}
	}
	/// Returns the underlying list of hops
	pub fn into_inner(&self) -> std::sync::Arc<crate::lightning_types::routing::RouteHint> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_inner();
		std::sync::Arc::new(crate::lightning_types::routing::RouteHint { inner: std::sync::RwLock::new(ret) })
	}
	/// The `RouteHint` which this PrivateRoute dereferences to (the native type's `Deref`
	/// implementation).
	///
	/// The returned value is a copy: changing it does not change this PrivateRoute.
	pub fn as_route_hint(&self) -> std::sync::Arc<crate::lightning_types::routing::RouteHint> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning_invoice::PrivateRoute as core::ops::Deref>::deref(&*this_guard);
		std::sync::Arc::new(crate::lightning_types::routing::RouteHint { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

/// Errors that may occur when constructing a new [`RawBolt11Invoice`] or [`Bolt11Invoice`]
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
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
impl core::fmt::Display for CreationError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for CreationError {}

/// Get the string representation of a CreationError
#[uniffi::export]
pub fn creation_error_to_str(obj: crate::lightning_invoice::CreationError) -> String {
	format!("{}", obj.into_native())
}

/// Errors that may occur when converting a [`RawBolt11Invoice`] to a [`Bolt11Invoice`]. They relate to
/// the requirements sections in BOLT #11
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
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
	/// The invoice's amount was not a whole number of millisatoshis or is too large to be
	/// represented.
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
impl core::fmt::Display for Bolt11SemanticError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for Bolt11SemanticError {}

/// Get the string representation of a Bolt11SemanticError
#[uniffi::export]
pub fn bolt11_semantic_error_to_str(obj: crate::lightning_invoice::Bolt11SemanticError) -> String {
	format!("{}", obj.into_native())
}

/// When signing using a fallible method either an user-supplied `SignError` or a [`CreationError`]
/// may occur.
#[derive(Clone, uniffi::Error)]
pub enum SignOrCreationError {
	/// An error occurred during signing
	SignError,
	/// An error occurred while building the transaction
	///
	/// (Natively the `CreationError` variant: exported as `CreationErrorVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	CreationErrorVariant(crate::lightning_invoice::CreationError),
}
impl SignOrCreationError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_invoice::SignOrCreationError<()>) -> Self {
		match native {
			lightning_invoice::SignOrCreationError::SignError(_, ..) => SignOrCreationError::SignError,
			lightning_invoice::SignOrCreationError::CreationError(orig_a, ..) => SignOrCreationError::CreationErrorVariant(crate::lightning_invoice::CreationError::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SignOrCreationError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_invoice::SignOrCreationError<()> {
		match self {
			SignOrCreationError::SignError => lightning_invoice::SignOrCreationError::SignError(()),
			SignOrCreationError::CreationErrorVariant(orig_a) => lightning_invoice::SignOrCreationError::CreationError(orig_a.into_native()),
		}
	}
}
impl core::fmt::Display for SignOrCreationError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl core::fmt::Debug for SignOrCreationError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			SignOrCreationError::SignError { .. } => "SignError",
			SignOrCreationError::CreationErrorVariant { .. } => "CreationError",
		})
	}
}
impl std::error::Error for SignOrCreationError {}

/// Get the string representation of a SignOrCreationError
#[uniffi::export]
pub fn sign_or_creation_error_to_str(obj: crate::lightning_invoice::SignOrCreationError) -> String {
	format!("{}", obj.into_native())
}

/// The maximum timestamp as [`Duration::as_secs`] since the Unix epoch allowed by [`BOLT 11`].
///
/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
///
/// (The native constant `lightning_invoice::MAX_TIMESTAMP`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_timestamp() -> u64 {
	let mut ret = lightning_invoice::MAX_TIMESTAMP;
	ret
}

/// Default expiry time as defined by [BOLT 11].
///
/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
///
/// (The native constant `lightning_invoice::DEFAULT_EXPIRY_TIME`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn default_expiry_time() -> u64 {
	let mut ret = lightning_invoice::DEFAULT_EXPIRY_TIME;
	ret
}

/// Default minimum final CLTV expiry as defined by [BOLT 11].
///
/// Note that this is *not* the same value as rust-lightning's minimum CLTV expiry.
///
/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
///
/// (The native constant `lightning_invoice::DEFAULT_MIN_FINAL_CLTV_EXPIRY_DELTA`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn default_min_final_cltv_expiry_delta() -> u64 {
	let mut ret = lightning_invoice::DEFAULT_MIN_FINAL_CLTV_EXPIRY_DELTA;
	ret
}

/// lightning-invoice will reject BOLT11 invoices that are longer than 7089 bytes.
///
/// ### Rationale
///
/// This value matches LND's implementation, which was chosen to be \"the max number
/// of bytes that can fit in a QR code\". LND's rationale is technically incorrect
/// as QR codes actually have a max capacity of 7089 _numeric_ characters and only
/// support up to 4296 all-uppercase alphanumeric characters. However, ecosystem-wide
/// consistency is more important.
///
/// (The native constant `lightning_invoice::MAX_LENGTH`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_length() -> u64 {
	let mut ret = lightning_invoice::MAX_LENGTH;
	ret as u64
}
