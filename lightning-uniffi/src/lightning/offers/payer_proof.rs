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

/// The BOLT 12 invoice that was paid.
#[derive(Clone, uniffi::Enum)]
pub enum PaidBolt12Invoice {
	/// A standard BOLT 12 invoice, allowing proof of payment.
	///
	/// The payer signing key needed to build a payer proof is re-derived from the invoice's own
	/// payer metadata, so no separate [`Nonce`] needs to be stored alongside it.
	///
	/// [`Nonce`]: crate::offers::nonce::Nonce
	///
	/// (Natively the `Bolt12Invoice` variant: exported as `Bolt12InvoiceVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	Bolt12InvoiceVariant(std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>),
	/// A static invoice used in async payments, where proof of payment is not possible.
	///
	/// (Natively the `StaticInvoice` variant: exported as `StaticInvoiceVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	StaticInvoiceVariant(std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>),
}
impl PaidBolt12Invoice {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::payer_proof::PaidBolt12Invoice) -> Self {
		match native {
			lightning::offers::payer_proof::PaidBolt12Invoice::Bolt12Invoice(orig_a, ..) => PaidBolt12Invoice::Bolt12InvoiceVariant(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::offers::payer_proof::PaidBolt12Invoice::StaticInvoice(orig_a, ..) => PaidBolt12Invoice::StaticInvoiceVariant(std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PaidBolt12Invoice are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::payer_proof::PaidBolt12Invoice {
		match self {
			PaidBolt12Invoice::Bolt12InvoiceVariant(orig_a) => lightning::offers::payer_proof::PaidBolt12Invoice::Bolt12Invoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			PaidBolt12Invoice::StaticInvoiceVariant(orig_a) => lightning::offers::payer_proof::PaidBolt12Invoice::StaticInvoice({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the PaidBolt12Invoice into a byte array which can be read by paid_bolt12_invoice_read
#[uniffi::export]
pub fn paid_bolt12_invoice_write(obj: crate::lightning::offers::payer_proof::PaidBolt12Invoice) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a PaidBolt12Invoice from a byte array, created by paid_bolt12_invoice_write
#[uniffi::export]
pub fn paid_bolt12_invoice_read(ser: Vec<u8>) -> Result<crate::lightning::offers::payer_proof::PaidBolt12Invoice, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::offers::payer_proof::PaidBolt12Invoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::offers::payer_proof::PaidBolt12Invoice::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Returns the [`Bolt12Invoice`] if the payment was for a standard BOLT 12 invoice.
#[uniffi::export]
pub fn paid_bolt12_invoice_bolt12_invoice(this: crate::lightning::offers::payer_proof::PaidBolt12Invoice) -> Option<std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::payer_proof::PaidBolt12Invoice::bolt12_invoice(&this_native);
	ret.map(|inner_val| std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
}

/// Returns the [`StaticInvoice`] if the payment was for an async payment.
#[uniffi::export]
pub fn paid_bolt12_invoice_static_invoice(this: crate::lightning::offers::payer_proof::PaidBolt12Invoice) -> Option<std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::payer_proof::PaidBolt12Invoice::static_invoice(&this_native);
	ret.map(|inner_val| std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
}

/// Creates a [`PayerProofBuilder`] for this paid invoice.
#[uniffi::export]
pub fn paid_bolt12_invoice_prove_payer(this: crate::lightning::offers::payer_proof::PaidBolt12Invoice, payment_preimage: lightning_types::payment::PaymentPreimage) -> Result<std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey>, crate::lightning::offers::payer_proof::PayerProofError> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::payer_proof::PaidBolt12Invoice::prove_payer(&this_native, payment_preimage);
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(crate::lightning::offers::payer_proof::PayerProofError::from_native(&e)),
	}
}

/// Creates a [`PayerProofBuilder`] with a pre-derived signing keypair.
///
/// The payer signing key is re-derived from the invoice's own payer metadata, failing early
/// if derivation fails. The supplied `payment_id` (e.g. from [`Event::PaymentSent`]) is
/// checked against the payment id recovered from that metadata to guard against a mismatched
/// invoice or key.
///
/// [`Event::PaymentSent`]: crate::events::Event::PaymentSent
#[uniffi::export]
pub fn paid_bolt12_invoice_prove_payer_derived(this: crate::lightning::offers::payer_proof::PaidBolt12Invoice, payment_preimage: lightning_types::payment::PaymentPreimage, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, payment_id: lightning::ln::channelmanager::PaymentId) -> Result<std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey>, crate::lightning::offers::payer_proof::PayerProofError> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::payer_proof::PaidBolt12Invoice::prove_payer_derived(&this_native, payment_preimage, &*expanded_key.inner.read().unwrap(), payment_id, &bitcoin::secp256k1::global::SECP256K1);
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(crate::lightning::offers::payer_proof::PayerProofError::from_native(&e)),
	}
}

/// Error when building or verifying a payer proof.
#[derive(Clone, uniffi::Error)]
pub enum PayerProofError {
	/// The invoice is not a [`Bolt12Invoice`] (e.g., it is a [`StaticInvoice`]).
	///
	/// [`StaticInvoice`]: crate::offers::static_invoice::StaticInvoice
	IncompatibleInvoice,
	/// The preimage doesn't match the invoice's payment hash.
	PreimageMismatch,
	/// Error during merkle tree operations.
	MerkleError(crate::lightning::offers::selective_disclosure::SelectiveDisclosureError),
	/// The invoice signature is invalid.
	InvalidInvoiceSignature,
	/// Failed to re-derive the payer signing key from the invoice's payer metadata.
	KeyDerivationFailed,
	/// The given TLV type cannot be included in a payer proof. Carries the offending
	/// type number. Reasons include `PAYER_METADATA_TYPE`, TLVs in `SIGNATURE_TYPES`,
	/// or TLVs in `PAYER_PROOF_DATA_TYPES`.
	DisallowedTlvType(u64),
	/// Error decoding the payer proof.
	///
	/// (Natively the `DecodeError` variant: exported as `DecodeErrorVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	DecodeErrorVariant(crate::lightning::ln::msgs::DecodeError),
}
impl PayerProofError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::payer_proof::PayerProofError) -> Self {
		match native {
			lightning::offers::payer_proof::PayerProofError::IncompatibleInvoice => PayerProofError::IncompatibleInvoice,
			lightning::offers::payer_proof::PayerProofError::PreimageMismatch => PayerProofError::PreimageMismatch,
			lightning::offers::payer_proof::PayerProofError::MerkleError(orig_a, ..) => PayerProofError::MerkleError(crate::lightning::offers::selective_disclosure::SelectiveDisclosureError::from_native(orig_a)),
			lightning::offers::payer_proof::PayerProofError::InvalidInvoiceSignature => PayerProofError::InvalidInvoiceSignature,
			lightning::offers::payer_proof::PayerProofError::KeyDerivationFailed => PayerProofError::KeyDerivationFailed,
			lightning::offers::payer_proof::PayerProofError::DisallowedTlvType(orig_a, ..) => PayerProofError::DisallowedTlvType(*orig_a),
			lightning::offers::payer_proof::PayerProofError::DecodeError(orig_a, ..) => PayerProofError::DecodeErrorVariant(crate::lightning::ln::msgs::DecodeError::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PayerProofError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::payer_proof::PayerProofError {
		match self {
			PayerProofError::IncompatibleInvoice => lightning::offers::payer_proof::PayerProofError::IncompatibleInvoice,
			PayerProofError::PreimageMismatch => lightning::offers::payer_proof::PayerProofError::PreimageMismatch,
			PayerProofError::MerkleError(orig_a) => lightning::offers::payer_proof::PayerProofError::MerkleError(orig_a.into_native()),
			PayerProofError::InvalidInvoiceSignature => lightning::offers::payer_proof::PayerProofError::InvalidInvoiceSignature,
			PayerProofError::KeyDerivationFailed => lightning::offers::payer_proof::PayerProofError::KeyDerivationFailed,
			PayerProofError::DisallowedTlvType(orig_a) => lightning::offers::payer_proof::PayerProofError::DisallowedTlvType(orig_a),
			PayerProofError::DecodeErrorVariant(orig_a) => lightning::offers::payer_proof::PayerProofError::DecodeError(orig_a.into_native()),
		}
	}
}
impl core::fmt::Display for PayerProofError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			PayerProofError::IncompatibleInvoice { .. } => "IncompatibleInvoice",
			PayerProofError::PreimageMismatch { .. } => "PreimageMismatch",
			PayerProofError::MerkleError { .. } => "MerkleError",
			PayerProofError::InvalidInvoiceSignature { .. } => "InvalidInvoiceSignature",
			PayerProofError::KeyDerivationFailed { .. } => "KeyDerivationFailed",
			PayerProofError::DisallowedTlvType { .. } => "DisallowedTlvType",
			PayerProofError::DecodeErrorVariant { .. } => "DecodeError",
		})
	}
}
impl core::fmt::Debug for PayerProofError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for PayerProofError {}

/// Constructs a PayerProofError from a SelectiveDisclosureError
#[uniffi::export]
pub fn payer_proof_error_from_selective_disclosure_error(value: crate::lightning::offers::selective_disclosure::SelectiveDisclosureError) -> crate::lightning::offers::payer_proof::PayerProofError {
	crate::lightning::offers::payer_proof::PayerProofError::from_native(&lightning::offers::payer_proof::PayerProofError::from(value.into_native()))
}

/// Constructs a PayerProofError from a DecodeError
#[uniffi::export]
pub fn payer_proof_error_from_decode_error(value: crate::lightning::ln::msgs::DecodeError) -> crate::lightning::offers::payer_proof::PayerProofError {
	crate::lightning::offers::payer_proof::PayerProofError::from_native(&lightning::offers::payer_proof::PayerProofError::from(value.into_native()))
}

/// A cryptographic proof that a BOLT 12 invoice was paid.
///
/// Contains the payment preimage, selective disclosure of invoice fields,
/// the invoice signature, and a payer signature proving who paid.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display)]
pub struct PayerProof {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::payer_proof::PayerProof>,
}
impl core::fmt::Debug for PayerProof {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for PayerProof {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl PayerProof {
	/// Serialize the PayerProof object into a byte array which can be read by PayerProof::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Parse a PayerProof from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::payer_proof::PayerProof as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// Creates a copy of this PayerProof: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The payment preimage proving the invoice was paid.
	pub fn payment_preimage(&self) -> lightning_types::payment::PaymentPreimage {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_preimage();
		ret
	}
	/// The payer's public key (who paid).
	pub fn payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_signing_pubkey();
		ret
	}
	/// The issuer's signing public key (the key that signed the invoice).
	pub fn issuer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer_signing_pubkey();
		ret
	}
	/// The payment hash.
	pub fn payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_hash();
		ret
	}
	/// The invoice signature over the merkle root.
	pub fn invoice_signature(&self) -> bitcoin::secp256k1::schnorr::Signature {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_signature();
		ret
	}
	/// The payer's schnorr signature proving who authorized the payment.
	pub fn proof_signature(&self) -> bitcoin::secp256k1::schnorr::Signature {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.proof_signature();
		ret
	}
	/// The disclosed offer description, if included in the proof.
	pub fn offer_description(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_description();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// The disclosed offer issuer, if included in the proof.
	pub fn offer_issuer(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_issuer();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// The disclosed invoice amount, if included in the proof.
	pub fn invoice_amount_msats(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_amount_msats();
		ret.map(|inner_ret| inner_ret)
	}
	/// The disclosed invoice creation time, if included in the proof.
	pub fn invoice_created_at(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_created_at();
		ret.map(|inner_ret| inner_ret)
	}
	/// A note the payer attached to this proof, if any.
	///
	/// This is distinct from [`InvoiceRequest::payer_note`]: the invoice-request note is
	/// sent to the payee at payment time, while this note is scoped to the proof and is
	/// committed to by the [`proof_signature`] alongside the invoice's merkle root.
	///
	/// [`InvoiceRequest::payer_note`]: crate::offers::invoice_request::InvoiceRequest::payer_note
	/// [`proof_signature`]: Self::proof_signature
	pub fn proof_note(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.proof_note();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// The merkle root of the original invoice.
	pub fn merkle_root(&self) -> bitcoin::hashes::sha256::Hash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.merkle_root();
		ret
	}
	/// The raw bytes of the payer proof.
	pub fn bytes(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.bytes();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Tries to convert a Bytes into a PayerProof (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::payer_proof::PayerProof as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// The `[u8]` which this PayerProof can be borrowed as (the native type's
	/// `AsRef<[u8]>` implementation).
	pub fn as_bytes(&self) -> Vec<u8> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::offers::payer_proof::PayerProof as core::convert::AsRef<[u8]>>::as_ref(&*this_guard);
		ret.iter().map(|inner_val| *inner_val).collect()
	}
}

/// Builds a [`PayerProof`] from a paid invoice and its preimage.
///
/// By default, only the required fields are included ([`payer_signing_pubkey`],
/// [`payment_hash`], [`issuer_signing_pubkey`]). Additional fields can be included for
/// selective disclosure using the `include_*` methods.
///
/// [`payer_signing_pubkey`]: PayerProof::payer_signing_pubkey
/// [`payment_hash`]: PayerProof::payment_hash
/// [`issuer_signing_pubkey`]: PayerProof::issuer_signing_pubkey
///
/// (This is the native `PayerProofBuilder<DerivedSigningPubkey>`: each instantiation of the generic
/// `PayerProofBuilder` in use is mapped as an object of its own.)
#[derive(uniffi::Object)]
pub struct PayerProofBuilderDerivedSigningPubkey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::payer_proof::PayerProofBuilder<lightning::offers::invoice::DerivedSigningPubkey>>,
}
#[uniffi::export]
impl PayerProofBuilderDerivedSigningPubkey {
	/// Creates a copy of this PayerProofBuilderDerivedSigningPubkey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Builds and signs a [`PayerProof`] using the keypair derived at construction time.
	pub fn build_and_sign(&self) -> Result<std::sync::Arc<crate::lightning::offers::payer_proof::PayerProof>, crate::lightning::offers::payer_proof::PayerProofError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.build_and_sign();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::payer_proof::PayerProof { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::payer_proof::PayerProofError::from_native(&e)),
		}
	}
	/// Include a specific TLV type in the proof.
	///
	/// Returns an error if the type is not allowed: `PAYER_METADATA_TYPE`, TLVs in
	/// `SIGNATURE_TYPES`, or TLVs in `PAYER_PROOF_DATA_TYPES`.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn include_type(self: std::sync::Arc<Self>, tlv_type: u64) -> Result<std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey>, crate::lightning::offers::payer_proof::PayerProofError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_type(tlv_type);
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(e) => return Err(crate::lightning::offers::payer_proof::PayerProofError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Include the offer description in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_offer_description(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_offer_description();
			*this_guard = ret;
		}
		self
	}
	/// Include the offer issuer in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_offer_issuer(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_offer_issuer();
			*this_guard = ret;
		}
		self
	}
	/// Include the invoice amount in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_invoice_amount(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_invoice_amount();
			*this_guard = ret;
		}
		self
	}
	/// Include the invoice creation timestamp in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_invoice_created_at(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_invoice_created_at();
			*this_guard = ret;
		}
		self
	}
	/// Attach a `proof_note` to this proof. The note is scoped to the proof and
	/// is committed to by the `proof_signature` alongside the invoice's merkle
	/// root. It is independent of any [`InvoiceRequest::payer_note`] set during
	/// the payment flow.
	///
	/// [`InvoiceRequest::payer_note`]: crate::offers::invoice_request::InvoiceRequest::payer_note
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_proof_note(self: std::sync::Arc<Self>, note: String) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderDerivedSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_proof_note(note);
			*this_guard = ret;
		}
		self
	}
}

/// Builds a [`PayerProof`] from a paid invoice and its preimage.
///
/// By default, only the required fields are included ([`payer_signing_pubkey`],
/// [`payment_hash`], [`issuer_signing_pubkey`]). Additional fields can be included for
/// selective disclosure using the `include_*` methods.
///
/// [`payer_signing_pubkey`]: PayerProof::payer_signing_pubkey
/// [`payment_hash`]: PayerProof::payment_hash
/// [`issuer_signing_pubkey`]: PayerProof::issuer_signing_pubkey
///
/// (This is the native `PayerProofBuilder<ExplicitSigningPubkey>`: each instantiation of the generic
/// `PayerProofBuilder` in use is mapped as an object of its own.)
#[derive(uniffi::Object)]
pub struct PayerProofBuilderExplicitSigningPubkey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::payer_proof::PayerProofBuilder<lightning::offers::invoice::ExplicitSigningPubkey>>,
}
#[uniffi::export]
impl PayerProofBuilderExplicitSigningPubkey {
	/// Creates a copy of this PayerProofBuilderExplicitSigningPubkey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Builds an [`UnsignedPayerProof`] that can be signed with [`UnsignedPayerProof::sign`].
	pub fn build(&self) -> Result<std::sync::Arc<crate::lightning::offers::payer_proof::UnsignedPayerProof>, crate::lightning::offers::payer_proof::PayerProofError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.build();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::payer_proof::UnsignedPayerProof { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::payer_proof::PayerProofError::from_native(&e)),
		}
	}
	/// Include a specific TLV type in the proof.
	///
	/// Returns an error if the type is not allowed: `PAYER_METADATA_TYPE`, TLVs in
	/// `SIGNATURE_TYPES`, or TLVs in `PAYER_PROOF_DATA_TYPES`.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn include_type(self: std::sync::Arc<Self>, tlv_type: u64) -> Result<std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey>, crate::lightning::offers::payer_proof::PayerProofError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_type(tlv_type);
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(e) => return Err(crate::lightning::offers::payer_proof::PayerProofError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Include the offer description in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_offer_description(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_offer_description();
			*this_guard = ret;
		}
		self
	}
	/// Include the offer issuer in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_offer_issuer(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_offer_issuer();
			*this_guard = ret;
		}
		self
	}
	/// Include the invoice amount in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_invoice_amount(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_invoice_amount();
			*this_guard = ret;
		}
		self
	}
	/// Include the invoice creation timestamp in the proof.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn include_invoice_created_at(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.include_invoice_created_at();
			*this_guard = ret;
		}
		self
	}
	/// Attach a `proof_note` to this proof. The note is scoped to the proof and
	/// is committed to by the `proof_signature` alongside the invoice's merkle
	/// root. It is independent of any [`InvoiceRequest::payer_note`] set during
	/// the payment flow.
	///
	/// [`InvoiceRequest::payer_note`]: crate::offers::invoice_request::InvoiceRequest::payer_note
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_proof_note(self: std::sync::Arc<Self>, note: String) -> std::sync::Arc<crate::lightning::offers::payer_proof::PayerProofBuilderExplicitSigningPubkey> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.with_proof_note(note);
			*this_guard = ret;
		}
		self
	}
}

/// An unsigned [`PayerProof`] ready for signing.
///
/// The serialised proof is stored as two byte buffers split at the
/// `proof_signature` TLV insertion point. [`Self::sign`] writes the freshly
/// computed `proof_signature` TLV between them to produce the final
/// [`PayerProof`] bytes, so no second serialisation pass is needed. The
/// [`TaggedHash`] is computed up front over the same concatenated stream.
#[derive(uniffi::Object)]
pub struct UnsignedPayerProof {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::payer_proof::UnsignedPayerProof>,
}
#[uniffi::export]
impl UnsignedPayerProof {
	/// Creates a copy of this UnsignedPayerProof: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Signs the [`UnsignedPayerProof`] using the given function.
	pub fn sign(&self, sign: std::sync::Arc<crate::lightning::offers::payer_proof::AnySignPayerProofFn>) -> Result<std::sync::Arc<crate::lightning::offers::payer_proof::PayerProof>, crate::lightning::offers::merkle::SignError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.sign(Clone::clone(&*sign));
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::payer_proof::PayerProof { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::merkle::SignError::from_native(&e)),
		}
	}
	/// The `TaggedHash` which this UnsignedPayerProof can be borrowed as (the native type's
	/// `AsRef<TaggedHash>` implementation).
	///
	/// The returned value is a copy: changing it does not change this UnsignedPayerProof.
	pub fn as_tagged_hash(&self) -> std::sync::Arc<crate::lightning::offers::merkle::TaggedHash> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::offers::payer_proof::UnsignedPayerProof as core::convert::AsRef<lightning::offers::merkle::TaggedHash>>::as_ref(&*this_guard);
		std::sync::Arc::new(crate::lightning::offers::merkle::TaggedHash { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

/// A function for signing an [`UnsignedPayerProof`].
///
/// (This is the interface implementations of SignPayerProofFn written against these bindings implement. An
/// implementation is wrapped in an [`AnySignPayerProofFn`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnySignPayerProofFn`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait SignPayerProofFn: Send + Sync {
	/// Signs a [`TaggedHash`] computed over the payer-proof TLV stream, excluding
	/// the `proof_signature` TLV being produced.
	fn sign_payer_proof(&self, message: std::sync::Arc<crate::lightning::offers::payer_proof::UnsignedPayerProof>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of SignPayerProofFn, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct SignPayerProofFnAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SignPayerProofFn>,
}
impl lightning::offers::payer_proof::SignPayerProofFn for SignPayerProofFnAdapter {
	fn sign_payer_proof(&self, message: &lightning::offers::payer_proof::UnsignedPayerProof) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = self.inner.sign_payer_proof(std::sync::Arc::new(crate::lightning::offers::payer_proof::UnsignedPayerProof { inner: std::sync::RwLock::new(Clone::clone(message)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of SignPayerProofFn an [`AnySignPayerProofFn`] holds: a (possibly foreign-language) implementation
/// of the [`SignPayerProofFn`] trait, called through its adapter.
/// This is what native code generic over a SignPayerProofFn is instantiated with (through the [`AnySignPayerProofFn`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum SignPayerProofFnImpl {
	/// A (possibly foreign-language) implementation of [`SignPayerProofFn`]
	Foreign(SignPayerProofFnAdapter),
}
impl lightning::offers::payer_proof::SignPayerProofFn for SignPayerProofFnImpl {
	#[inline]
	fn sign_payer_proof(&self, message: &lightning::offers::payer_proof::UnsignedPayerProof) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		match self {
			SignPayerProofFnImpl::Foreign(this_impl) => lightning::offers::payer_proof::SignPayerProofFn::sign_payer_proof(this_impl, message),
		}
	}
}

/// Some implementation of SignPayerProofFn: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`SignPayerProofFn`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnySignPayerProofFn` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the `AnySignPayerProofFn`
/// itself right after passing it on. An implementation must not store an `AnySignPayerProofFn` of
/// itself, nor anything else which holds it - directly or through other objects: neither would ever
/// be freed. Make the `AnySignPayerProofFn` where it is passed instead. An implementation which
/// needs an object it was given to holds a weak reference (of its language) to the very object the
/// application keeps, or releases its reference at shutdown. See "Object lifetimes and reference
/// cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnySignPayerProofFn {
	/// The implementation held
	pub(crate) inner: SignPayerProofFnImpl,
}
impl core::ops::Deref for AnySignPayerProofFn {
	type Target = SignPayerProofFnImpl;
	fn deref(&self) -> &SignPayerProofFnImpl { &self.inner }
}
impl lightning::offers::payer_proof::SignPayerProofFn for AnySignPayerProofFn {
	#[inline]
	fn sign_payer_proof(&self, message: &lightning::offers::payer_proof::UnsignedPayerProof) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		lightning::offers::payer_proof::SignPayerProofFn::sign_payer_proof(&self.inner, message)
	}
}
#[uniffi::export]
impl AnySignPayerProofFn {
	/// Wraps an implementation of the [`SignPayerProofFn`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnySignPayerProofFn` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn SignPayerProofFn>) -> Self {
		Self { inner: SignPayerProofFnImpl::Foreign(SignPayerProofFnAdapter { inner: implementation }) }
	}
	/// Signs a [`TaggedHash`] computed over the payer-proof TLV stream, excluding
	/// the `proof_signature` TLV being produced.
	pub fn sign_payer_proof(&self, message: std::sync::Arc<crate::lightning::offers::payer_proof::UnsignedPayerProof>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError> {
		let mut ret = lightning::offers::payer_proof::SignPayerProofFn::sign_payer_proof(&self.inner, &*message.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Human-readable prefix for payer proofs in bech32 encoding.
///
/// (The native constant `lightning::offers::payer_proof::PAYER_PROOF_HRP`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn payer_proof_hrp() -> String {
	let mut ret = lightning::offers::payer_proof::PAYER_PROOF_HRP;
	ret.to_owned()
}
