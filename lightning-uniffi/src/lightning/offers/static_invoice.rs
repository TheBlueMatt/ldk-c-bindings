// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and encoding for static BOLT 12 invoices.

/// A `StaticInvoice` is a reusable payment request corresponding to an [`Offer`].
///
/// A static invoice may be sent in response to an [`InvoiceRequest`] and includes all the
/// information needed to pay the recipient. However, unlike [`Bolt12Invoice`]s, static invoices do
/// not provide proof-of-payment. Therefore, [`Bolt12Invoice`]s should be preferred when the
/// recipient is online to provide one.
///
/// [`Offer`]: crate::offers::offer::Offer
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct StaticInvoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::static_invoice::StaticInvoice>,
}
impl core::fmt::Debug for StaticInvoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for StaticInvoice {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for StaticInvoice {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl StaticInvoice {
	/// Serialize the StaticInvoice object into a byte array which can be read by StaticInvoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a StaticInvoice from a byte array, created by StaticInvoice::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::static_invoice::StaticInvoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this StaticInvoice: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Paths to the recipient originating from publicly reachable nodes, including information
	/// needed for routing payments across them.
	///
	/// Blinded paths provide recipient privacy by obfuscating its node id. Note, however, that this
	/// privacy is lost if a public node id is used for
	///[`StaticInvoice::signing_pubkey`].
	///
	/// The returned value is a copy: changing it does not change this StaticInvoice.
	pub fn payment_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::payment::BlindedPaymentPath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Duration since the Unix epoch when the invoice was created.
	pub fn created_at(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.created_at();
		ret
	}
	/// Duration since
	///[`StaticInvoice::created_at`]
	/// when the invoice has expired and therefore should no longer be paid.
	pub fn relative_expiry(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.relative_expiry();
		ret
	}
	/// Whether the invoice has expired.
	pub fn is_expired(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired();
		ret
	}
	/// Whether the invoice has expired given the current time as duration since the Unix epoch.
	pub fn is_expired_no_std(&self, duration_since_epoch: std::time::Duration) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired_no_std(duration_since_epoch);
		ret
	}
	/// Fallback addresses for paying the invoice on-chain, in order of most-preferred to
	/// least-preferred.
	pub fn fallbacks(&self) -> Vec<bitcoin::Address> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fallbacks();
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Features pertaining to paying an invoice.
	///
	/// The returned value is a copy: changing it does not change this StaticInvoice.
	pub fn invoice_features(&self) -> std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_features();
		std::sync::Arc::new(crate::lightning_types::features::Bolt12InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The public key corresponding to the key used to sign the invoice.
	///
	/// This will be:
	/// - [`Offer::issuer_signing_pubkey`] if it's `Some`, otherwise
	/// - the final blinded node id from a [`BlindedMessagePath`] in [`Offer::paths`] if `None`.
	///
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	pub fn signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signing_pubkey();
		ret
	}
	/// The chain that must be used when paying the invoice. [`StaticInvoice`]s currently can only be
	/// created from offers that support a single chain.
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// Opaque bytes set by the originating [`Offer::metadata`].
	///
	/// [`Offer::metadata`]: crate::offers::offer::Offer::metadata
	pub fn metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// The minimum amount required for a successful payment of a single item.
	///
	/// From [`Offer::amount`].
	///
	/// [`Offer::amount`]: crate::offers::offer::Offer::amount
	pub fn amount(&self) -> Option<crate::lightning::offers::offer::Amount> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount();
		ret.map(|inner_ret| crate::lightning::offers::offer::Amount::from_native(&inner_ret))
	}
	/// Features pertaining to the originating [`Offer`], from [`Offer::offer_features`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::offer_features`]: crate::offers::offer::Offer::offer_features
	///
	/// The returned value is a copy: changing it does not change this StaticInvoice.
	pub fn offer_features(&self) -> std::sync::Arc<crate::lightning_types::features::OfferFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_features();
		std::sync::Arc::new(crate::lightning_types::features::OfferFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// A complete description of the purpose of the originating offer, from [`Offer::description`].
	///
	/// [`Offer::description`]: crate::offers::offer::Offer::description
	pub fn description(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Duration since the Unix epoch when an invoice should no longer be requested, from
	/// [`Offer::absolute_expiry`].
	///
	/// [`Offer::absolute_expiry`]: crate::offers::offer::Offer::absolute_expiry
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// The issuer of the offer, from [`Offer::issuer`].
	///
	/// [`Offer::issuer`]: crate::offers::offer::Offer::issuer
	pub fn issuer(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Paths to the node that may supply the invoice on the recipient's behalf, originating from
	/// publicly reachable nodes. Taken from [`Offer::paths`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	///
	/// The returned value is a copy: changing it does not change this StaticInvoice.
	pub fn offer_message_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_message_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Paths to the recipient for indicating that a held HTLC is available to claim when they next
	/// come online.
	///
	/// The returned value is a copy: changing it does not change this StaticInvoice.
	pub fn held_htlc_available_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.held_htlc_available_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The quantity of items supported, from [`Offer::supported_quantity`].
	///
	/// [`Offer::supported_quantity`]: crate::offers::offer::Offer::supported_quantity
	pub fn supported_quantity(&self) -> crate::lightning::offers::offer::Quantity {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		crate::lightning::offers::offer::Quantity::from_native(&ret)
	}
	/// The public key used by the recipient to sign invoices, from
	/// [`Offer::issuer_signing_pubkey`].
	///
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	pub fn issuer_signing_pubkey(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer_signing_pubkey();
		ret.map(|inner_ret| inner_ret)
	}
	/// Signature of the invoice verified using [`StaticInvoice::signing_pubkey`].
	pub fn signature(&self) -> bitcoin::secp256k1::schnorr::Signature {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signature();
		ret
	}
	/// Whether the invoice contains any TLV record with a type at or above the experimental
	/// invoice range, i.e., a type of 4,000,000,000 or above.
	///
	/// Such records are valid per the spec, but unknown to this version of LDK, so invoices
	/// containing them should generally not be paid.
	pub fn has_records_above_experimental_range(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.has_records_above_experimental_range();
		ret
	}
	/// Whether the [`Offer`] that this invoice is based on is expired.
	pub fn is_offer_expired(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_offer_expired();
		ret
	}
	/// Whether the [`Offer`] that this invoice is based on is expired, given the current time as
	/// duration since the Unix epoch.
	pub fn is_offer_expired_no_std(&self, duration_since_epoch: std::time::Duration) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_offer_expired_no_std(duration_since_epoch);
		ret
	}
	/// Returns the [`OfferId`] corresponding to the originating [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn offer_id(&self) -> std::sync::Arc<crate::lightning::offers::offer::OfferId> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_id();
		std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: std::sync::RwLock::new(ret) })
	}
	/// Tries to convert a Bytes into a StaticInvoice (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::static_invoice::StaticInvoice as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
}

/// A semantically valid [`StaticInvoice`] that hasn't been signed.
#[derive(uniffi::Object)]
pub struct UnsignedStaticInvoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::static_invoice::UnsignedStaticInvoice>,
}
#[uniffi::export]
impl UnsignedStaticInvoice {
	/// Creates a copy of this UnsignedStaticInvoice: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Signs the [`TaggedHash`] of the invoice using the given function.
	///
	/// Note: The hash computation may have included unknown, odd TLV records.
	pub fn sign(&self, sign: std::sync::Arc<crate::lightning::offers::static_invoice::AnySignStaticInvoiceFn>) -> Result<std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, crate::lightning::offers::merkle::SignError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.sign(Clone::clone(&*sign));
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::merkle::SignError::from_native(&e)),
		}
	}
	/// Paths to the recipient originating from publicly reachable nodes, including information
	/// needed for routing payments across them.
	///
	/// Blinded paths provide recipient privacy by obfuscating its node id. Note, however, that this
	/// privacy is lost if a public node id is used for
	///[`UnsignedStaticInvoice::signing_pubkey`].
	///
	/// The returned value is a copy: changing it does not change this UnsignedStaticInvoice.
	pub fn payment_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::payment::BlindedPaymentPath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Duration since the Unix epoch when the invoice was created.
	pub fn created_at(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.created_at();
		ret
	}
	/// Duration since
	///[`UnsignedStaticInvoice::created_at`]
	/// when the invoice has expired and therefore should no longer be paid.
	pub fn relative_expiry(&self) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.relative_expiry();
		ret
	}
	/// Whether the invoice has expired.
	pub fn is_expired(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired();
		ret
	}
	/// Whether the invoice has expired given the current time as duration since the Unix epoch.
	pub fn is_expired_no_std(&self, duration_since_epoch: std::time::Duration) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired_no_std(duration_since_epoch);
		ret
	}
	/// Fallback addresses for paying the invoice on-chain, in order of most-preferred to
	/// least-preferred.
	pub fn fallbacks(&self) -> Vec<bitcoin::Address> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fallbacks();
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Features pertaining to paying an invoice.
	///
	/// The returned value is a copy: changing it does not change this UnsignedStaticInvoice.
	pub fn invoice_features(&self) -> std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_features();
		std::sync::Arc::new(crate::lightning_types::features::Bolt12InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The public key corresponding to the key used to sign the invoice.
	///
	/// This will be:
	/// - [`Offer::issuer_signing_pubkey`] if it's `Some`, otherwise
	/// - the final blinded node id from a [`BlindedMessagePath`] in [`Offer::paths`] if `None`.
	///
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	pub fn signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signing_pubkey();
		ret
	}
	/// The chain that must be used when paying the invoice. [`StaticInvoice`]s currently can only be
	/// created from offers that support a single chain.
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// Opaque bytes set by the originating [`Offer::metadata`].
	///
	/// [`Offer::metadata`]: crate::offers::offer::Offer::metadata
	pub fn metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// The minimum amount required for a successful payment of a single item.
	///
	/// From [`Offer::amount`].
	///
	/// [`Offer::amount`]: crate::offers::offer::Offer::amount
	pub fn amount(&self) -> Option<crate::lightning::offers::offer::Amount> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount();
		ret.map(|inner_ret| crate::lightning::offers::offer::Amount::from_native(&inner_ret))
	}
	/// Features pertaining to the originating [`Offer`], from [`Offer::offer_features`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::offer_features`]: crate::offers::offer::Offer::offer_features
	///
	/// The returned value is a copy: changing it does not change this UnsignedStaticInvoice.
	pub fn offer_features(&self) -> std::sync::Arc<crate::lightning_types::features::OfferFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_features();
		std::sync::Arc::new(crate::lightning_types::features::OfferFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// A complete description of the purpose of the originating offer, from [`Offer::description`].
	///
	/// [`Offer::description`]: crate::offers::offer::Offer::description
	pub fn description(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Duration since the Unix epoch when an invoice should no longer be requested, from
	/// [`Offer::absolute_expiry`].
	///
	/// [`Offer::absolute_expiry`]: crate::offers::offer::Offer::absolute_expiry
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// The issuer of the offer, from [`Offer::issuer`].
	///
	/// [`Offer::issuer`]: crate::offers::offer::Offer::issuer
	pub fn issuer(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Paths to the node that may supply the invoice on the recipient's behalf, originating from
	/// publicly reachable nodes. Taken from [`Offer::paths`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	///
	/// The returned value is a copy: changing it does not change this UnsignedStaticInvoice.
	pub fn offer_message_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_message_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Paths to the recipient for indicating that a held HTLC is available to claim when they next
	/// come online.
	///
	/// The returned value is a copy: changing it does not change this UnsignedStaticInvoice.
	pub fn held_htlc_available_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.held_htlc_available_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The quantity of items supported, from [`Offer::supported_quantity`].
	///
	/// [`Offer::supported_quantity`]: crate::offers::offer::Offer::supported_quantity
	pub fn supported_quantity(&self) -> crate::lightning::offers::offer::Quantity {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		crate::lightning::offers::offer::Quantity::from_native(&ret)
	}
	/// The public key used by the recipient to sign invoices, from
	/// [`Offer::issuer_signing_pubkey`].
	///
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	pub fn issuer_signing_pubkey(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer_signing_pubkey();
		ret.map(|inner_ret| inner_ret)
	}
	/// The `TaggedHash` which this UnsignedStaticInvoice can be borrowed as (the native type's
	/// `AsRef<TaggedHash>` implementation).
	///
	/// The returned value is a copy: changing it does not change this UnsignedStaticInvoice.
	pub fn as_tagged_hash(&self) -> std::sync::Arc<crate::lightning::offers::merkle::TaggedHash> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::offers::static_invoice::UnsignedStaticInvoice as core::convert::AsRef<lightning::offers::merkle::TaggedHash>>::as_ref(&*this_guard);
		std::sync::Arc::new(crate::lightning::offers::merkle::TaggedHash { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

/// A function for signing an [`UnsignedStaticInvoice`].
///
/// (This is the interface implementations of SignStaticInvoiceFn written against these bindings implement. An
/// implementation is wrapped in an [`AnySignStaticInvoiceFn`] to be handed to anything which takes one.)
#[uniffi::export(with_foreign)]
pub trait SignStaticInvoiceFn: Send + Sync {
	/// Signs a [`TaggedHash`] computed over the merkle root of `message`'s TLV stream.
	fn sign_invoice(&self, message: std::sync::Arc<crate::lightning::offers::static_invoice::UnsignedStaticInvoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of SignStaticInvoiceFn, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct SignStaticInvoiceFnAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SignStaticInvoiceFn>,
}
impl lightning::offers::static_invoice::SignStaticInvoiceFn for SignStaticInvoiceFnAdapter {
	fn sign_invoice(&self, message: &lightning::offers::static_invoice::UnsignedStaticInvoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = self.inner.sign_invoice(std::sync::Arc::new(crate::lightning::offers::static_invoice::UnsignedStaticInvoice { inner: std::sync::RwLock::new(Clone::clone(message)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of SignStaticInvoiceFn an [`AnySignStaticInvoiceFn`] holds: a (possibly foreign-language) implementation
/// of the [`SignStaticInvoiceFn`] trait, called through its adapter.
/// This is what native code generic over a SignStaticInvoiceFn is instantiated with (through the [`AnySignStaticInvoiceFn`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum SignStaticInvoiceFnImpl {
	/// A (possibly foreign-language) implementation of [`SignStaticInvoiceFn`]
	Foreign(SignStaticInvoiceFnAdapter),
}
impl lightning::offers::static_invoice::SignStaticInvoiceFn for SignStaticInvoiceFnImpl {
	#[inline]
	fn sign_invoice(&self, message: &lightning::offers::static_invoice::UnsignedStaticInvoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		match self {
			SignStaticInvoiceFnImpl::Foreign(this_impl) => lightning::offers::static_invoice::SignStaticInvoiceFn::sign_invoice(this_impl, message),
		}
	}
}

/// Some implementation of SignStaticInvoiceFn: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`SignStaticInvoiceFn`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
#[derive(uniffi::Object, Clone)]
pub struct AnySignStaticInvoiceFn {
	/// The implementation held
	pub(crate) inner: SignStaticInvoiceFnImpl,
}
impl core::ops::Deref for AnySignStaticInvoiceFn {
	type Target = SignStaticInvoiceFnImpl;
	fn deref(&self) -> &SignStaticInvoiceFnImpl { &self.inner }
}
impl lightning::offers::static_invoice::SignStaticInvoiceFn for AnySignStaticInvoiceFn {
	#[inline]
	fn sign_invoice(&self, message: &lightning::offers::static_invoice::UnsignedStaticInvoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		lightning::offers::static_invoice::SignStaticInvoiceFn::sign_invoice(&self.inner, message)
	}
}
#[uniffi::export]
impl AnySignStaticInvoiceFn {
	/// Wraps an implementation of the [`SignStaticInvoiceFn`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn SignStaticInvoiceFn>) -> Self {
		Self { inner: SignStaticInvoiceFnImpl::Foreign(SignStaticInvoiceFnAdapter { inner: implementation }) }
	}
	/// Signs a [`TaggedHash`] computed over the merkle root of `message`'s TLV stream.
	pub fn sign_invoice(&self, message: std::sync::Arc<crate::lightning::offers::static_invoice::UnsignedStaticInvoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError> {
		let mut ret = lightning::offers::static_invoice::SignStaticInvoiceFn::sign_invoice(&self.inner, &*message.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}
