// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and encoding for `invoice_request` messages.
//!
//! An [`InvoiceRequest`] can be built from a parsed [`Offer`] as an \"offer to be paid\". It is
//! typically constructed by a customer and sent to the merchant who had published the corresponding
//! offer. The recipient of the request responds with a [`Bolt12Invoice`].
//!
//! For an \"offer for money\" (e.g., refund, ATM withdrawal), where an offer doesn't exist as a
//! precursor, see [`Refund`].
//!
//! [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
//! [`Refund`]: crate::offers::refund::Refund
//!
//! ```
//! extern crate bitcoin;
//! extern crate lightning;
//!
//! use bitcoin::network::Network;
//! use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
//! use lightning::ln::channelmanager::PaymentId;
//! use lightning::ln::inbound_payment::ExpandedKey;
//! use lightning::types::features::OfferFeatures;
//! use lightning::offers::invoice_request::UnsignedInvoiceRequest;
//! # use lightning::offers::nonce::Nonce;
//! use lightning::offers::offer::Offer;
//! # use lightning::sign::EntropySource;
//! use lightning::util::ser::Writeable;
//!
//! # struct FixedEntropy;
//! # impl EntropySource for FixedEntropy {
//! #     fn get_secure_random_bytes(&self) -> [u8; 32] {
//! #         [42; 32]
//! #     }
//! # }
//! # fn parse() -> Result<(), lightning::offers::parse::Bolt12ParseError> {
//! let expanded_key = ExpandedKey::new([42; 32]);
//! # let entropy = FixedEntropy {};
//! # let nonce = Nonce::from_entropy_source(&entropy);
//! let secp_ctx = Secp256k1::new();
//! let payment_id = PaymentId([1; 32]);
//! let mut buffer = Vec::new();
//!
//! # use lightning::offers::invoice_request::InvoiceRequestBuilder;
//! # <InvoiceRequestBuilder<_>>::from(
//! \"lno1qcp4256ypq\"
//!     .parse::<Offer>()?
//!     .request_invoice(&expanded_key, nonce, &secp_ctx, payment_id)?
//! # )
//!     .chain(Network::Testnet)?
//!     .amount_msats(1000)?
//!     .quantity(5)?
//!     .payer_note(\"foo\".to_string())
//!     .build_and_sign()?
//!     .write(&mut buffer)
//!     .unwrap();
//! # Ok(())
//! # }
//! ```

/// Builds an [`InvoiceRequest`] from an [`Offer`] for the \"offer to be paid\" flow.
///
/// See [module-level documentation] for usage.
///
/// [module-level documentation]: self
///
/// This is a view of the OffersMessageFlow whose method returned it, as that object was at the time:
/// later changes to the OffersMessageFlow do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
/// It may also borrow from what that method was passed (Offer), which it
/// keeps alive - as that was at the time - in the same way.
#[derive(uniffi::Object)]
pub struct InvoiceRequestBuilder {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed or consumed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<InvoiceRequestBuilderLifetime>>>,
}
/// Names the native InvoiceRequestBuilder at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct InvoiceRequestBuilderLifetime;
impl crate::GuardLifetime for InvoiceRequestBuilderLifetime {
	type Guard<'a> = lightning::offers::invoice_request::InvoiceRequestBuilder<'a, 'a, bitcoin::secp256k1::All>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::offers::invoice_request::InvoiceRequestBuilder<'static, 'static, bitcoin::secp256k1::All>) -> &'s lightning::offers::invoice_request::InvoiceRequestBuilder<'a, 'a, bitcoin::secp256k1::All> { guard }
}
#[uniffi::export]
impl InvoiceRequestBuilder {
	/// Builds a signed [`InvoiceRequest`] after checking for valid semantics.
	pub fn build_and_sign(&self) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_holder = self.inner.write().unwrap().take();
		let this_holder = this_holder.expect("InvoiceRequestBuilder was freed, or consumed by an earlier call, and can no longer be used");
		this_holder.consume(|mut this| {
			let mut ret = this.build_and_sign();
			match ret {
				Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) })),
				Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		})
	}
	/// Sets the [`InvoiceRequest::chain`] of the given [`Network`] for paying an invoice. If not
	/// called, [`Network::Bitcoin`] is assumed. Errors if the chain for `network` is not supported
	/// by the offer.
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails the native object has been consumed, and this object can
	/// no longer be used.)
	pub fn chain(self: std::sync::Arc<Self>, network: bitcoin::network::Network) -> Result<std::sync::Arc<Self>, crate::lightning::offers::parse::Bolt12SemanticError> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| this.chain(network)) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(e) => return Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Sets the [`InvoiceRequest::amount_msats`] for paying an invoice. Errors if `amount_msats` is
	/// not at least the expected invoice amount (i.e., [`Offer::amount`] times [`quantity`]).
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// [`quantity`]: Self::quantity
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails the native object has been consumed, and this object can
	/// no longer be used.)
	pub fn amount_msats(self: std::sync::Arc<Self>, amount_msats: u64) -> Result<std::sync::Arc<Self>, crate::lightning::offers::parse::Bolt12SemanticError> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| this.amount_msats(amount_msats)) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(e) => return Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Sets [`InvoiceRequest::quantity`] of items. If not set, `1` is assumed. Errors if `quantity`
	/// does not conform to [`Offer::is_valid_quantity`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails the native object has been consumed, and this object can
	/// no longer be used.)
	pub fn quantity(self: std::sync::Arc<Self>, quantity: u64) -> Result<std::sync::Arc<Self>, crate::lightning::offers::parse::Bolt12SemanticError> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| this.quantity(quantity)) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(e) => return Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Sets the [`InvoiceRequest::payer_note`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn payer_note(self: std::sync::Arc<Self>, payer_note: String) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.payer_note(payer_note))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Sets the [`InvoiceRequest::offer_from_hrn`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn sourced_from_human_readable_name(self: std::sync::Arc<Self>, hrn: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.sourced_from_human_readable_name({ let inner_lock = hrn.inner.read().unwrap(); Clone::clone(&*inner_lock) }))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Releases the native InvoiceRequestBuilder and this view's share of the OffersMessageFlow it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
}

/// Builds an [`InvoiceRequest`] from an [`Offer`] for the \"offer to be paid\" flow.
///
/// See [module-level documentation] for usage.
///
/// [module-level documentation]: self
///
/// This borrows from the object whose method returned it (Offer or OfferFromHrn),
/// as that object was at the time: later changes to it do not show through. It keeps that
/// value alive until it is freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct InvoiceRequestWithDerivedPayerSigningPubkeyBuilder {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<InvoiceRequestWithDerivedPayerSigningPubkeyBuilderLifetime>>>,
}
/// Names the native InvoiceRequestWithDerivedPayerSigningPubkeyBuilder at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct InvoiceRequestWithDerivedPayerSigningPubkeyBuilderLifetime;
impl crate::GuardLifetime for InvoiceRequestWithDerivedPayerSigningPubkeyBuilderLifetime {
	type Guard<'a> = lightning::offers::invoice_request::InvoiceRequestWithDerivedPayerSigningPubkeyBuilder<'a, 'a>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::offers::invoice_request::InvoiceRequestWithDerivedPayerSigningPubkeyBuilder<'static, 'static>) -> &'s lightning::offers::invoice_request::InvoiceRequestWithDerivedPayerSigningPubkeyBuilder<'a, 'a> { guard }
}
#[uniffi::export]
impl InvoiceRequestWithDerivedPayerSigningPubkeyBuilder {
	/// Builds a signed [`InvoiceRequest`] after checking for valid semantics.
	pub fn build_and_sign(&self) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("InvoiceRequestWithDerivedPayerSigningPubkeyBuilder was freed and can no longer be used").get();
		let mut this = Clone::clone(this_guard);
		let mut ret = this.build_and_sign();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) })),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Sets the [`InvoiceRequest::chain`] of the given [`Network`] for paying an invoice. If not
	/// called, [`Network::Bitcoin`] is assumed. Errors if the chain for `network` is not supported
	/// by the offer.
	///
	/// Successive calls to this method will override the previous setting.
	pub fn chain(&self, network: bitcoin::network::Network) -> Result<(), crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestWithDerivedPayerSigningPubkeyBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.chain(network);
			match ret {
				Ok(res) => Ok(()),
				Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		})
	}
	/// Sets the [`InvoiceRequest::amount_msats`] for paying an invoice. Errors if `amount_msats` is
	/// not at least the expected invoice amount (i.e., [`Offer::amount`] times [`quantity`]).
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// [`quantity`]: Self::quantity
	pub fn amount_msats(&self, amount_msats: u64) -> Result<(), crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestWithDerivedPayerSigningPubkeyBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.amount_msats(amount_msats);
			match ret {
				Ok(res) => Ok(()),
				Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		})
	}
	/// Sets [`InvoiceRequest::quantity`] of items. If not set, `1` is assumed. Errors if `quantity`
	/// does not conform to [`Offer::is_valid_quantity`].
	///
	/// Successive calls to this method will override the previous setting.
	pub fn quantity(&self, quantity: u64) -> Result<(), crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestWithDerivedPayerSigningPubkeyBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.quantity(quantity);
			match ret {
				Ok(res) => Ok(()),
				Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		})
	}
	/// Sets the [`InvoiceRequest::payer_note`].
	///
	/// Successive calls to this method will override the previous setting.
	pub fn payer_note(&self, payer_note: String) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestWithDerivedPayerSigningPubkeyBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.payer_note(payer_note);
			ret
		})
	}
	/// Sets the [`InvoiceRequest::offer_from_hrn`].
	///
	/// Successive calls to this method will override the previous setting.
	pub fn sourced_from_human_readable_name(&self, hrn: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("InvoiceRequestWithDerivedPayerSigningPubkeyBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.sourced_from_human_readable_name({ let inner_lock = hrn.inner.read().unwrap(); Clone::clone(&*inner_lock) });
			ret
		})
	}
	/// Releases the native InvoiceRequestWithDerivedPayerSigningPubkeyBuilder and its share of the object it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
	/// Creates a copy of this InvoiceRequestWithDerivedPayerSigningPubkeyBuilder: a new, independent object holding a clone of the native
	/// value, which borrows from (and keeps alive) what this one borrows from. Later changes to
	/// either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let this_lock = self.inner.read().unwrap();
		let native_copy = this_lock.as_ref().expect("InvoiceRequestWithDerivedPayerSigningPubkeyBuilder was freed and can no longer be used").derive(|this_guard, _| Clone::clone(this_guard));
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(Some(native_copy)) })
	}
}

/// A semantically valid [`InvoiceRequest`] that hasn't been signed.
///
/// # Serialization
///
/// This is serialized as a TLV stream, which includes TLV records from the originating message. As
/// such, it may include unknown, odd TLV records.
#[derive(uniffi::Object)]
pub struct UnsignedInvoiceRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::invoice_request::UnsignedInvoiceRequest>,
}
#[uniffi::export]
impl UnsignedInvoiceRequest {
	/// Serialize the UnsignedInvoiceRequest object into a byte array which can be read by UnsignedInvoiceRequest::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Creates a copy of this UnsignedInvoiceRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the [`TaggedHash`] of the invoice to sign.
	///
	/// The returned value is a copy: changing it does not change this UnsignedInvoiceRequest.
	pub fn tagged_hash(&self) -> std::sync::Arc<crate::lightning::offers::merkle::TaggedHash> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tagged_hash();
		std::sync::Arc::new(crate::lightning::offers::merkle::TaggedHash { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Signs the [`TaggedHash`] of the invoice request using the given function.
	///
	/// Note: The hash computation may have included unknown, odd TLV records.
	pub fn sign(&self, sign: std::sync::Arc<crate::lightning::offers::invoice_request::AnySignInvoiceRequestFn>) -> Result<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, crate::lightning::offers::merkle::SignError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.sign(Clone::clone(&*sign));
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) })),
			Err(e) => Err(crate::lightning::offers::merkle::SignError::from_native(&e)),
		}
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
	/// The returned value is a copy: changing it does not change this UnsignedInvoiceRequest.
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
	/// The returned value is a copy: changing it does not change this UnsignedInvoiceRequest.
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
	/// An unpredictable series of bytes, typically containing information about the derivation of
	/// [`payer_signing_pubkey`].
	///
	/// [`payer_signing_pubkey`]: Self::payer_signing_pubkey
	pub fn payer_metadata(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_metadata();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// A chain from [`Offer::chains`] that the offer is valid for.
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// The amount to pay in msats (i.e., the minimum lightning-payable unit for [`chain`]), which
	/// must be greater than or equal to [`Offer::amount`], converted if necessary.
	///
	/// [`chain`]: Self::chain
	pub fn amount_msats(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_msats();
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns whether an amount was set in the request; otherwise, if [`amount_msats`] is `Some`
	/// then it was inferred from the [`Offer::amount`] and [`quantity`].
	///
	/// [`amount_msats`]: Self::amount_msats
	/// [`quantity`]: Self::quantity
	pub fn has_amount_msats(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.has_amount_msats();
		ret
	}
	/// Features pertaining to requesting an invoice.
	///
	/// The returned value is a copy: changing it does not change this UnsignedInvoiceRequest.
	pub fn invoice_request_features(&self) -> std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_request_features();
		std::sync::Arc::new(crate::lightning_types::features::InvoiceRequestFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The quantity of the offer's item conforming to [`Offer::is_valid_quantity`].
	pub fn quantity(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.quantity();
		ret.map(|inner_ret| inner_ret)
	}
	/// A possibly transient pubkey used to sign the invoice request.
	pub fn payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_signing_pubkey();
		ret
	}
	/// A payer-provided note which will be seen by the recipient and reflected back in the invoice
	/// response.
	pub fn payer_note(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_note();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// If the [`Offer`] was sourced from a BIP 353 Human Readable Name, this should be set by the
	/// builder to indicate the original [`HumanReadableName`] which was resolved.
	///
	/// The returned value is a copy: changing it does not change this UnsignedInvoiceRequest.
	pub fn offer_from_hrn(&self) -> Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_from_hrn();
		ret.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Tries to convert a Bytes into a UnsignedInvoiceRequest (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::invoice_request::UnsignedInvoiceRequest as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// The `TaggedHash` which this UnsignedInvoiceRequest can be borrowed as (the native type's
	/// `AsRef<TaggedHash>` implementation).
	///
	/// The returned value is a copy: changing it does not change this UnsignedInvoiceRequest.
	pub fn as_tagged_hash(&self) -> std::sync::Arc<crate::lightning::offers::merkle::TaggedHash> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::offers::invoice_request::UnsignedInvoiceRequest as core::convert::AsRef<lightning::offers::merkle::TaggedHash>>::as_ref(&*this_guard);
		std::sync::Arc::new(crate::lightning::offers::merkle::TaggedHash { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

/// A function for signing an [`UnsignedInvoiceRequest`].
///
/// (This is the interface implementations of SignInvoiceRequestFn written against these bindings implement. An
/// implementation is wrapped in an [`AnySignInvoiceRequestFn`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnySignInvoiceRequestFn`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait SignInvoiceRequestFn: Send + Sync {
	/// Signs a [`TaggedHash`] computed over the merkle root of `message`'s TLV stream.
	fn sign_invoice_request(&self, message: std::sync::Arc<crate::lightning::offers::invoice_request::UnsignedInvoiceRequest>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of SignInvoiceRequestFn, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct SignInvoiceRequestFnAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SignInvoiceRequestFn>,
}
impl lightning::offers::invoice_request::SignInvoiceRequestFn for SignInvoiceRequestFnAdapter {
	fn sign_invoice_request(&self, message: &lightning::offers::invoice_request::UnsignedInvoiceRequest) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = self.inner.sign_invoice_request(std::sync::Arc::new(crate::lightning::offers::invoice_request::UnsignedInvoiceRequest { inner: std::sync::RwLock::new(Clone::clone(message)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of SignInvoiceRequestFn an [`AnySignInvoiceRequestFn`] holds: a (possibly foreign-language) implementation
/// of the [`SignInvoiceRequestFn`] trait, called through its adapter.
/// This is what native code generic over a SignInvoiceRequestFn is instantiated with (through the [`AnySignInvoiceRequestFn`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum SignInvoiceRequestFnImpl {
	/// A (possibly foreign-language) implementation of [`SignInvoiceRequestFn`]
	Foreign(SignInvoiceRequestFnAdapter),
}
impl lightning::offers::invoice_request::SignInvoiceRequestFn for SignInvoiceRequestFnImpl {
	#[inline]
	fn sign_invoice_request(&self, message: &lightning::offers::invoice_request::UnsignedInvoiceRequest) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		match self {
			SignInvoiceRequestFnImpl::Foreign(this_impl) => lightning::offers::invoice_request::SignInvoiceRequestFn::sign_invoice_request(this_impl, message),
		}
	}
}

/// Some implementation of SignInvoiceRequestFn: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`SignInvoiceRequestFn`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnySignInvoiceRequestFn` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the
/// `AnySignInvoiceRequestFn` itself right after passing it on. An implementation must not store an
/// `AnySignInvoiceRequestFn` of itself, nor anything else which holds it - directly or through
/// other objects: neither would ever be freed. Make the `AnySignInvoiceRequestFn` where it is
/// passed instead. An implementation which needs an object it was given to holds a weak reference
/// (of its language) to the very object the application keeps, or releases its reference at
/// shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnySignInvoiceRequestFn {
	/// The implementation held
	pub(crate) inner: SignInvoiceRequestFnImpl,
}
impl core::ops::Deref for AnySignInvoiceRequestFn {
	type Target = SignInvoiceRequestFnImpl;
	fn deref(&self) -> &SignInvoiceRequestFnImpl { &self.inner }
}
impl lightning::offers::invoice_request::SignInvoiceRequestFn for AnySignInvoiceRequestFn {
	#[inline]
	fn sign_invoice_request(&self, message: &lightning::offers::invoice_request::UnsignedInvoiceRequest) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		lightning::offers::invoice_request::SignInvoiceRequestFn::sign_invoice_request(&self.inner, message)
	}
}
#[uniffi::export]
impl AnySignInvoiceRequestFn {
	/// Wraps an implementation of the [`SignInvoiceRequestFn`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnySignInvoiceRequestFn` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn SignInvoiceRequestFn>) -> Self {
		Self { inner: SignInvoiceRequestFnImpl::Foreign(SignInvoiceRequestFnAdapter { inner: implementation }) }
	}
	/// Signs a [`TaggedHash`] computed over the merkle root of `message`'s TLV stream.
	pub fn sign_invoice_request(&self, message: std::sync::Arc<crate::lightning::offers::invoice_request::UnsignedInvoiceRequest>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError> {
		let mut ret = lightning::offers::invoice_request::SignInvoiceRequestFn::sign_invoice_request(&self.inner, &*message.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// An `InvoiceRequest` is a request for a [`Bolt12Invoice`] formulated from an [`Offer`].
///
/// An offer may provide choices such as quantity, amount, chain, features, etc. An invoice request
/// specifies these such that its recipient can send an invoice for payment.
///
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct InvoiceRequest {
	/// The underlying native Rust object, shared with the views borrowing from it: whatever
	/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under
	/// a live view
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::offers::invoice_request::InvoiceRequest>>,
}
impl core::fmt::Debug for InvoiceRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&**self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for InvoiceRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&**self.inner.read().unwrap(), &**other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl InvoiceRequest {
	/// Serialize the InvoiceRequest object into a byte array which can be read by InvoiceRequest::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&**self.inner.read().unwrap())
	}
	/// Read a InvoiceRequest from a byte array, created by InvoiceRequest::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::invoice_request::InvoiceRequest as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this InvoiceRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&**self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(native_copy)) })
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
	/// The returned value is a copy: changing it does not change this InvoiceRequest.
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
	/// The returned value is a copy: changing it does not change this InvoiceRequest.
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
	/// An unpredictable series of bytes, typically containing information about the derivation of
	/// [`payer_signing_pubkey`].
	///
	/// [`payer_signing_pubkey`]: Self::payer_signing_pubkey
	pub fn payer_metadata(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_metadata();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// A chain from [`Offer::chains`] that the offer is valid for.
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// The amount to pay in msats (i.e., the minimum lightning-payable unit for [`chain`]), which
	/// must be greater than or equal to [`Offer::amount`], converted if necessary.
	///
	/// [`chain`]: Self::chain
	pub fn amount_msats(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_msats();
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns whether an amount was set in the request; otherwise, if [`amount_msats`] is `Some`
	/// then it was inferred from the [`Offer::amount`] and [`quantity`].
	///
	/// [`amount_msats`]: Self::amount_msats
	/// [`quantity`]: Self::quantity
	pub fn has_amount_msats(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.has_amount_msats();
		ret
	}
	/// Features pertaining to requesting an invoice.
	///
	/// The returned value is a copy: changing it does not change this InvoiceRequest.
	pub fn invoice_request_features(&self) -> std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_request_features();
		std::sync::Arc::new(crate::lightning_types::features::InvoiceRequestFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The quantity of the offer's item conforming to [`Offer::is_valid_quantity`].
	pub fn quantity(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.quantity();
		ret.map(|inner_ret| inner_ret)
	}
	/// A possibly transient pubkey used to sign the invoice request.
	pub fn payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_signing_pubkey();
		ret
	}
	/// A payer-provided note which will be seen by the recipient and reflected back in the invoice
	/// response.
	pub fn payer_note(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_note();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// If the [`Offer`] was sourced from a BIP 353 Human Readable Name, this should be set by the
	/// builder to indicate the original [`HumanReadableName`] which was resolved.
	///
	/// The returned value is a copy: changing it does not change this InvoiceRequest.
	pub fn offer_from_hrn(&self) -> Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_from_hrn();
		ret.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Verifies that the request was for an offer created using the given key by checking the
	/// metadata from the offer.
	///
	/// Returns the verified request which contains the derived keys needed to sign a
	/// [`Bolt12Invoice`] for the request if they could be extracted from the metadata.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn verify_using_metadata(&self, key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.verify_using_metadata(&*key.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::from_native(&res)),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Verifies that the request was for an offer created using the given key by checking a nonce
	/// included with the [`BlindedMessagePath`] for which the request was sent through.
	///
	/// Returns the verified request which contains the derived keys needed to sign a
	/// [`Bolt12Invoice`] for the request if they could be extracted from the metadata.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn verify_using_recipient_data(&self, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.verify_using_recipient_data({ let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &*key.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::from_native(&res)),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Signature of the invoice request using [`payer_signing_pubkey`].
	///
	/// [`payer_signing_pubkey`]: Self::payer_signing_pubkey
	pub fn signature(&self) -> bitcoin::secp256k1::schnorr::Signature {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signature();
		ret
	}
	/// Creates an [`InvoiceBuilder`] for the request with the given required fields and using the
	/// [`Duration`] since [`std::time::SystemTime::UNIX_EPOCH`] as the creation time.
	///
	/// See [`InvoiceRequest::respond_with_no_std`] for further details where the aforementioned
	/// creation time is used for the `created_at` parameter.
	///
	/// [`Duration`]: core::time::Duration
	///
	/// The returned InvoiceWithExplicitSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_with(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::invoice_request::InvoiceRequest| {
			let mut ret = view_this.respond_with(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceBuilder`] for the request with the given required fields.
	///
	/// Unless [`InvoiceBuilder::relative_expiry`] is set, the invoice will expire two hours after
	/// `created_at`, which is used to set [`Bolt12Invoice::created_at`].
	///Useful for non-`std` builds where [`std::time::SystemTime`] is not available.
	///
	/// The caller is expected to remember the preimage of `payment_hash` in order to claim a payment
	/// for the invoice.
	///
	/// The `payment_paths` parameter is useful for maintaining the payment recipient's privacy. It
	/// must contain one or more elements ordered from most-preferred to least-preferred, if there's
	/// a preference. Note, however, that any privacy is lost if a public node id was used for
	/// [`Offer::issuer_signing_pubkey`].
	///
	/// Errors if the request contains unknown required features.
	///
	/// # Note
	///
	/// If the originating [`Offer`] was created using [`OfferBuilder::deriving_signing_pubkey`],
	/// then first use [`InvoiceRequest::verify_using_metadata`] or
	/// [`InvoiceRequest::verify_using_recipient_data`] and then [`InvoiceRequestVerifiedFromOffer`] methods
	/// instead.
	///
	/// [`Bolt12Invoice::created_at`]: crate::offers::invoice::Bolt12Invoice::created_at
	/// [`OfferBuilder::deriving_signing_pubkey`]: crate::offers::offer::OfferBuilder::deriving_signing_pubkey
	///
	/// The returned InvoiceWithExplicitSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_with_no_std(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash, created_at: std::time::Duration) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::invoice_request::InvoiceRequest| {
			let mut ret = view_this.respond_with_no_std(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash, created_at);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Tries to convert a Bytes into a InvoiceRequest (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::invoice_request::InvoiceRequest as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
}

/// An [`InvoiceRequest`] that has been verified by [`InvoiceRequest::verify_using_metadata`] or
/// [`InvoiceRequest::verify_using_recipient_data`] and exposes different ways to respond depending
/// on whether the signing keys were derived.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct VerifiedInvoiceRequest {
	/// The underlying native Rust object, shared with the views borrowing from it: whatever
	/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under
	/// a live view
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::offers::invoice_request::VerifiedInvoiceRequest>>,
}
impl core::fmt::Debug for VerifiedInvoiceRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&**self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl VerifiedInvoiceRequest {
	/// The identifier of the [`Offer`] for which the [`InvoiceRequest`] was made.
	///
	/// The returned value is a copy: changing it does not change this VerifiedInvoiceRequest. To change this
	/// VerifiedInvoiceRequest, pass the changed value to `set_offer_id`.
	pub fn get_offer_id(&self) -> std::sync::Arc<crate::lightning::offers::offer::OfferId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).offer_id;
		std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The identifier of the [`Offer`] for which the [`InvoiceRequest`] was made.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this VerifiedInvoiceRequest.
	pub fn set_offer_id(&self, val: std::sync::Arc<crate::lightning::offers::offer::OfferId>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).offer_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Keys used for signing a [`Bolt12Invoice`] if they can be derived.
	///
	/// If `Some`, must call [`respond_using_derived_keys`] when responding. Otherwise, call
	/// [`respond_with`].
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`respond_using_derived_keys`]: Self::respond_using_derived_keys
	/// [`respond_with`]: Self::respond_with
	pub fn get_keys(&self) -> Option<bitcoin::secp256k1::Keypair> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).keys;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Keys used for signing a [`Bolt12Invoice`] if they can be derived.
	///
	/// If `Some`, must call [`respond_using_derived_keys`] when responding. Otherwise, call
	/// [`respond_with`].
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`respond_using_derived_keys`]: Self::respond_using_derived_keys
	/// [`respond_with`]: Self::respond_with
	pub fn set_keys(&self, val: Option<bitcoin::secp256k1::Keypair>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).keys = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this VerifiedInvoiceRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&**self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(native_copy)) })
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
	/// The returned value is a copy: changing it does not change this VerifiedInvoiceRequest.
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
	/// The returned value is a copy: changing it does not change this VerifiedInvoiceRequest.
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
	/// An unpredictable series of bytes, typically containing information about the derivation of
	/// [`payer_signing_pubkey`].
	///
	/// [`payer_signing_pubkey`]: Self::payer_signing_pubkey
	pub fn payer_metadata(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_metadata();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// A chain from [`Offer::chains`] that the offer is valid for.
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// The amount to pay in msats (i.e., the minimum lightning-payable unit for [`chain`]), which
	/// must be greater than or equal to [`Offer::amount`], converted if necessary.
	///
	/// [`chain`]: Self::chain
	pub fn amount_msats(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_msats();
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns whether an amount was set in the request; otherwise, if [`amount_msats`] is `Some`
	/// then it was inferred from the [`Offer::amount`] and [`quantity`].
	///
	/// [`amount_msats`]: Self::amount_msats
	/// [`quantity`]: Self::quantity
	pub fn has_amount_msats(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.has_amount_msats();
		ret
	}
	/// Features pertaining to requesting an invoice.
	///
	/// The returned value is a copy: changing it does not change this VerifiedInvoiceRequest.
	pub fn invoice_request_features(&self) -> std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_request_features();
		std::sync::Arc::new(crate::lightning_types::features::InvoiceRequestFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The quantity of the offer's item conforming to [`Offer::is_valid_quantity`].
	pub fn quantity(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.quantity();
		ret.map(|inner_ret| inner_ret)
	}
	/// A possibly transient pubkey used to sign the invoice request.
	pub fn payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_signing_pubkey();
		ret
	}
	/// A payer-provided note which will be seen by the recipient and reflected back in the invoice
	/// response.
	pub fn payer_note(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_note();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// If the [`Offer`] was sourced from a BIP 353 Human Readable Name, this should be set by the
	/// builder to indicate the original [`HumanReadableName`] which was resolved.
	///
	/// The returned value is a copy: changing it does not change this VerifiedInvoiceRequest.
	pub fn offer_from_hrn(&self) -> Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_from_hrn();
		ret.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Fetch the [`InvoiceRequestFields`] for this verified invoice.
	///
	/// These are fields which we expect to be useful when receiving a payment for this invoice
	/// request, and include the returned [`InvoiceRequestFields`] in the
	/// [`PaymentContext::Bolt12Offer`].
	///
	/// [`PaymentContext::Bolt12Offer`]: crate::blinded_path::payment::PaymentContext::Bolt12Offer
	pub fn fields(&self) -> std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestFields> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.fields();
		std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequestFields { inner: std::sync::RwLock::new(ret) })
	}
	/// Creates an [`InvoiceBuilder`] for the request with the given required fields and using the
	/// [`Duration`] since [`std::time::SystemTime::UNIX_EPOCH`] as the creation time.
	///
	/// See [`InvoiceRequest::respond_with_no_std`] for further details where the aforementioned
	/// creation time is used for the `created_at` parameter.
	///
	/// [`Duration`]: core::time::Duration
	///
	/// The returned InvoiceWithExplicitSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_with(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::invoice_request::VerifiedInvoiceRequest| {
			let mut ret = view_this.respond_with(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceBuilder`] for the request with the given required fields.
	///
	/// Unless [`InvoiceBuilder::relative_expiry`] is set, the invoice will expire two hours after
	/// `created_at`, which is used to set [`Bolt12Invoice::created_at`].
	///Useful for non-`std` builds where [`std::time::SystemTime`] is not available.
	///
	/// The caller is expected to remember the preimage of `payment_hash` in order to claim a payment
	/// for the invoice.
	///
	/// The `payment_paths` parameter is useful for maintaining the payment recipient's privacy. It
	/// must contain one or more elements ordered from most-preferred to least-preferred, if there's
	/// a preference. Note, however, that any privacy is lost if a public node id was used for
	/// [`Offer::issuer_signing_pubkey`].
	///
	/// Errors if the request contains unknown required features.
	///
	/// # Note
	///
	/// If the originating [`Offer`] was created using [`OfferBuilder::deriving_signing_pubkey`],
	/// then first use [`InvoiceRequest::verify_using_metadata`] or
	/// [`InvoiceRequest::verify_using_recipient_data`] and then [`InvoiceRequestVerifiedFromOffer`] methods
	/// instead.
	///
	/// [`Bolt12Invoice::created_at`]: crate::offers::invoice::Bolt12Invoice::created_at
	/// [`OfferBuilder::deriving_signing_pubkey`]: crate::offers::offer::OfferBuilder::deriving_signing_pubkey
	///
	/// The returned InvoiceWithExplicitSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_with_no_std(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash, created_at: std::time::Duration) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::invoice_request::VerifiedInvoiceRequest| {
			let mut ret = view_this.respond_with_no_std(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash, created_at);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceBuilder`] for the request using the given required fields and that uses
	/// derived signing keys from the originating [`Offer`] to sign the [`Bolt12Invoice`]. Must use
	/// the same [`ExpandedKey`] as the one used to create the offer.
	///
	/// See [`InvoiceRequest::respond_with`] for further details.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	///
	/// The returned InvoiceWithDerivedSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_using_derived_keys(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::invoice_request::VerifiedInvoiceRequest| {
			let mut ret = view_this.respond_using_derived_keys(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceBuilder`] for the request using the given required fields and that uses
	/// derived signing keys from the originating [`Offer`] to sign the [`Bolt12Invoice`]. Must use
	/// the same [`ExpandedKey`] as the one used to create the offer.
	///
	/// See [`InvoiceRequest::respond_with_no_std`] for further details.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	///
	/// The returned InvoiceWithDerivedSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_using_derived_keys_no_std(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash, created_at: std::time::Duration) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::invoice_request::VerifiedInvoiceRequest| {
			let mut ret = view_this.respond_using_derived_keys_no_std(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash, created_at);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
}

/// Represents a [`VerifiedInvoiceRequest`], along with information about how the resulting
/// [`Bolt12Invoice`] should be signed.
///
/// The signing strategy determines whether the signing keys are:
/// - Derived either from the originating [`Offer`]’s metadata or recipient_data, or
/// - Explicitly provided.
///
/// This distinction is required to produce a valid, signed [`Bolt12Invoice`] from a verified request.
///
/// For more on key derivation strategies, see:
/// [`InvoiceRequest::verify_using_metadata`] and [`InvoiceRequest::verify_using_recipient_data`].
///
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
#[derive(Clone, uniffi::Enum)]
pub enum InvoiceRequestVerifiedFromOffer {
	/// A verified invoice request that uses signing keys derived from the originating [`Offer`]’s metadata or recipient_data.
	DerivedKeys(std::sync::Arc<crate::lightning::offers::invoice_request::VerifiedInvoiceRequest>),
	/// A verified invoice request that requires explicitly provided signing keys to sign the resulting [`Bolt12Invoice`].
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	ExplicitKeys(std::sync::Arc<crate::lightning::offers::invoice_request::VerifiedInvoiceRequest>),
}
impl InvoiceRequestVerifiedFromOffer {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Self {
		match native {
			lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::DerivedKeys(orig_a, ..) => InvoiceRequestVerifiedFromOffer::DerivedKeys(std::sync::Arc::new(crate::lightning::offers::invoice_request::VerifiedInvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(orig_a))) })),
			lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::ExplicitKeys(orig_a, ..) => InvoiceRequestVerifiedFromOffer::ExplicitKeys(std::sync::Arc::new(crate::lightning::offers::invoice_request::VerifiedInvoiceRequest { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(orig_a))) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of InvoiceRequestVerifiedFromOffer are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer {
		match self {
			InvoiceRequestVerifiedFromOffer::DerivedKeys(orig_a) => lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::DerivedKeys({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&**inner_lock) }),
			InvoiceRequestVerifiedFromOffer::ExplicitKeys(orig_a) => lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::ExplicitKeys({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&**inner_lock) }),
		}
	}
}

/// Returns the `OfferId` of the offer this invoice request is for.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_offer_id(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> std::sync::Arc<crate::lightning::offers::offer::OfferId> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::offer_id(&this_native);
	std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: std::sync::RwLock::new(ret) })
}

/// The chains that may be used when paying a requested invoice (e.g., bitcoin mainnet).
/// Payments must be denominated in units of the minimal lightning-payable unit (e.g., msats)
/// for the selected chain.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_chains(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Vec<bitcoin::constants::ChainHash> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::chains(&this_native);
	ret.into_iter().map(|inner_ret| inner_ret).collect()
}

/// Opaque bytes set by the originator. Useful for authentication and validating fields since it
/// is reflected in `invoice_request` messages along with all the other fields from the `offer`.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_metadata(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<Vec<u8>> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::metadata(&this_native);
	ret.map(|inner_val| inner_val.clone())
}

/// The minimum amount required for a successful payment of a single item.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_amount(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<crate::lightning::offers::offer::Amount> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::amount(&this_native);
	ret.map(|inner_ret| crate::lightning::offers::offer::Amount::from_native(&inner_ret))
}

/// A complete description of the purpose of the payment. Intended to be displayed to the user
/// but with the caveat that it has not been verified in any way.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_description(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<String> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::description(&this_native);
	ret.map(|inner_ret| format!("{}", inner_ret))
}

/// Features pertaining to the offer.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_offer_features(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> std::sync::Arc<crate::lightning_types::features::OfferFeatures> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::offer_features(&this_native);
	std::sync::Arc::new(crate::lightning_types::features::OfferFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
}

/// Duration since the Unix epoch when an invoice should no longer be requested.
///
/// If `None`, the offer does not expire.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_absolute_expiry(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<std::time::Duration> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::absolute_expiry(&this_native);
	ret.map(|inner_ret| inner_ret)
}

/// The issuer of the offer, possibly beginning with `user@domain` or `domain`. Intended to be
/// displayed to the user but with the caveat that it has not been verified in any way.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_issuer(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<String> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::issuer(&this_native);
	ret.map(|inner_ret| format!("{}", inner_ret))
}

/// Paths to the recipient originating from publicly reachable nodes. Blinded paths provide
/// recipient privacy by obfuscating its node id.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_paths(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::paths(&this_native);
	ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
}

/// The quantity of items supported.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_supported_quantity(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> crate::lightning::offers::offer::Quantity {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::supported_quantity(&this_native);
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
#[uniffi::export]
pub fn invoice_request_verified_from_offer_issuer_signing_pubkey(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<bitcoin::secp256k1::PublicKey> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::issuer_signing_pubkey(&this_native);
	ret.map(|inner_ret| inner_ret)
}

/// An unpredictable series of bytes, typically containing information about the derivation of
/// [`payer_signing_pubkey`].
///
/// [`payer_signing_pubkey`]: Self::payer_signing_pubkey
#[uniffi::export]
pub fn invoice_request_verified_from_offer_payer_metadata(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Vec<u8> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::payer_metadata(&this_native);
	ret.iter().map(|inner_val| *inner_val).collect()
}

/// A chain from [`Offer::chains`] that the offer is valid for.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_chain(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> bitcoin::constants::ChainHash {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::chain(&this_native);
	ret
}

/// The amount to pay in msats (i.e., the minimum lightning-payable unit for [`chain`]), which
/// must be greater than or equal to [`Offer::amount`], converted if necessary.
///
/// [`chain`]: Self::chain
#[uniffi::export]
pub fn invoice_request_verified_from_offer_amount_msats(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<u64> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::amount_msats(&this_native);
	ret.map(|inner_ret| inner_ret)
}

/// Returns whether an amount was set in the request; otherwise, if [`amount_msats`] is `Some`
/// then it was inferred from the [`Offer::amount`] and [`quantity`].
///
/// [`amount_msats`]: Self::amount_msats
/// [`quantity`]: Self::quantity
#[uniffi::export]
pub fn invoice_request_verified_from_offer_has_amount_msats(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> bool {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::has_amount_msats(&this_native);
	ret
}

/// Features pertaining to requesting an invoice.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_invoice_request_features(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::invoice_request_features(&this_native);
	std::sync::Arc::new(crate::lightning_types::features::InvoiceRequestFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
}

/// The quantity of the offer's item conforming to [`Offer::is_valid_quantity`].
#[uniffi::export]
pub fn invoice_request_verified_from_offer_quantity(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<u64> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::quantity(&this_native);
	ret.map(|inner_ret| inner_ret)
}

/// A possibly transient pubkey used to sign the invoice request.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_payer_signing_pubkey(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> bitcoin::secp256k1::PublicKey {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::payer_signing_pubkey(&this_native);
	ret
}

/// A payer-provided note which will be seen by the recipient and reflected back in the invoice
/// response.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_payer_note(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<String> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::payer_note(&this_native);
	ret.map(|inner_ret| format!("{}", inner_ret))
}

/// If the [`Offer`] was sourced from a BIP 353 Human Readable Name, this should be set by the
/// builder to indicate the original [`HumanReadableName`] which was resolved.
#[uniffi::export]
pub fn invoice_request_verified_from_offer_offer_from_hrn(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::offer_from_hrn(&this_native);
	ret.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
}

/// Fetch the [`InvoiceRequestFields`] for this verified invoice.
///
/// These are fields which we expect to be useful when receiving a payment for this invoice
/// request, and include the returned [`InvoiceRequestFields`] in the
/// [`PaymentContext::Bolt12Offer`].
///
/// [`PaymentContext::Bolt12Offer`]: crate::blinded_path::payment::PaymentContext::Bolt12Offer
#[uniffi::export]
pub fn invoice_request_verified_from_offer_fields(this: crate::lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer) -> std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestFields> {
	let this_native = this.into_native();
	let mut ret = lightning::offers::invoice_request::InvoiceRequestVerifiedFromOffer::fields(&this_native);
	std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequestFields { inner: std::sync::RwLock::new(ret) })
}

/// Fields sent in an [`InvoiceRequest`] message to include in [`PaymentContext::Bolt12Offer`].
///
/// [`PaymentContext::Bolt12Offer`]: crate::blinded_path::payment::PaymentContext::Bolt12Offer
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct InvoiceRequestFields {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::invoice_request::InvoiceRequestFields>,
}
impl core::fmt::Debug for InvoiceRequestFields {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for InvoiceRequestFields {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl InvoiceRequestFields {
	/// Constructs a new InvoiceRequestFields given each field
	#[uniffi::constructor]
	pub fn new(payer_signing_pubkey_arg: bitcoin::secp256k1::PublicKey, quantity_arg: Option<u64>, payer_note_truncated_arg: Option<std::sync::Arc<crate::lightning_types::string::UntrustedString>>, human_readable_name_arg: Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::invoice_request::InvoiceRequestFields {
			payer_signing_pubkey: payer_signing_pubkey_arg,
			quantity: quantity_arg.map(|inner_arg| inner_arg),
			payer_note_truncated: payer_note_truncated_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			human_readable_name: human_readable_name_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the InvoiceRequestFields object into a byte array which can be read by InvoiceRequestFields::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a InvoiceRequestFields from a byte array, created by InvoiceRequestFields::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::invoice_request::InvoiceRequestFields as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// A possibly transient pubkey used to sign the invoice request.
	pub fn get_payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payer_signing_pubkey;
		Clone::clone(inner_val)
	}
	/// A possibly transient pubkey used to sign the invoice request.
	pub fn set_payer_signing_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().payer_signing_pubkey = val;
	}
	/// The quantity of the offer's item conforming to [`Offer::is_valid_quantity`].
	pub fn get_quantity(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).quantity;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The quantity of the offer's item conforming to [`Offer::is_valid_quantity`].
	pub fn set_quantity(&self, val: Option<u64>) {
		self.inner.write().unwrap().quantity = val.map(|inner_arg| inner_arg);
	}
	/// A payer-provided note which will be seen by the recipient and reflected back in the invoice
	/// response. Truncated to [`PAYER_NOTE_LIMIT`] characters.
	///
	/// The returned value is a copy: changing it does not change this InvoiceRequestFields. To change this
	/// InvoiceRequestFields, pass the changed value to `set_payer_note_truncated`.
	pub fn get_payer_note_truncated(&self) -> Option<std::sync::Arc<crate::lightning_types::string::UntrustedString>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payer_note_truncated;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// A payer-provided note which will be seen by the recipient and reflected back in the invoice
	/// response. Truncated to [`PAYER_NOTE_LIMIT`] characters.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this InvoiceRequestFields.
	pub fn set_payer_note_truncated(&self, val: Option<std::sync::Arc<crate::lightning_types::string::UntrustedString>>) {
		self.inner.write().unwrap().payer_note_truncated = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The Human Readable Name which the sender indicated they were paying to.
	///
	/// The returned value is a copy: changing it does not change this InvoiceRequestFields. To change this
	/// InvoiceRequestFields, pass the changed value to `set_human_readable_name`.
	pub fn get_human_readable_name(&self) -> Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).human_readable_name;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::onion_message::dns_resolution::HumanReadableName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The Human Readable Name which the sender indicated they were paying to.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this InvoiceRequestFields.
	pub fn set_human_readable_name(&self, val: Option<std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>>) {
		self.inner.write().unwrap().human_readable_name = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this InvoiceRequestFields: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
