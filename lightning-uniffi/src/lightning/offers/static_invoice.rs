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
pub struct StaticInvoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::static_invoice::StaticInvoice>,
}
#[uniffi::export]
impl StaticInvoice {
	/// Serialize the StaticInvoice object into a byte array which can be read by StaticInvoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a StaticInvoice from a byte array, created by StaticInvoice::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::offers::static_invoice::StaticInvoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(StaticInvoice { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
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
	/// Duration since the Unix epoch when an invoice should no longer be requested, from
	/// [`Offer::absolute_expiry`].
	///
	/// [`Offer::absolute_expiry`]: crate::offers::offer::Offer::absolute_expiry
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// The quantity of items supported, from [`Offer::supported_quantity`].
	///
	/// [`Offer::supported_quantity`]: crate::offers::offer::Offer::supported_quantity
	pub fn supported_quantity(&self) -> std::sync::Arc<crate::lightning::offers::offer::Quantity> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		std::sync::Arc::new(crate::lightning::offers::offer::Quantity { inner: std::sync::RwLock::new(ret) })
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
}

/// A semantically valid [`StaticInvoice`] that hasn't been signed.
#[derive(uniffi::Object)]
pub struct UnsignedStaticInvoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::static_invoice::UnsignedStaticInvoice>,
}
#[uniffi::export]
impl UnsignedStaticInvoice {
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
	/// Duration since the Unix epoch when an invoice should no longer be requested, from
	/// [`Offer::absolute_expiry`].
	///
	/// [`Offer::absolute_expiry`]: crate::offers::offer::Offer::absolute_expiry
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// The quantity of items supported, from [`Offer::supported_quantity`].
	///
	/// [`Offer::supported_quantity`]: crate::offers::offer::Offer::supported_quantity
	pub fn supported_quantity(&self) -> std::sync::Arc<crate::lightning::offers::offer::Quantity> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		std::sync::Arc::new(crate::lightning::offers::offer::Quantity { inner: std::sync::RwLock::new(ret) })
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
}
