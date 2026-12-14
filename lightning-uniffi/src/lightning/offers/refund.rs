// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and encoding for refunds.
//!
//! A [`Refund`] is an \"offer for money\" and is typically constructed by a merchant and presented
//! directly to the customer. The recipient responds with a [`Bolt12Invoice`] to be paid.
//!
//! This is an [`InvoiceRequest`] produced *not* in response to an [`Offer`].
//!
//! [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
//! [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
//! [`Offer`]: crate::offers::offer::Offer
//!
//! # Example
//!
//! ```
//! extern crate bitcoin;
//! extern crate core;
//! extern crate lightning;
//!
//! use core::convert::TryFrom;
//! use core::time::Duration;
//!
//! use bitcoin::network::Network;
//! use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
//! use lightning::offers::parse::Bolt12ParseError;
//! use lightning::offers::refund::{Refund, RefundBuilder};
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
//! let refund = RefundBuilder::new(vec![1; 32], pubkey, 20_000)?
//!     .description(\"coffee, large\".to_string())
//!     .absolute_expiry(expiration.duration_since(SystemTime::UNIX_EPOCH).unwrap())
//!     .issuer(\"Foo Bar\".to_string())
//!     .path(create_blinded_path())
//!     .path(create_another_blinded_path())
//!     .chain(Network::Bitcoin)
//!     .payer_note(\"refund for order #12345\".to_string())
//!     .build()?;
//!
//! // Encode as a bech32 string for use in a QR code.
//! let encoded_refund = refund.to_string();
//!
//! // Parse from a bech32 string after scanning from a QR code.
//! let refund = encoded_refund.parse::<Refund>()?;
//!
//! // Encode refund as raw bytes.
//! let mut bytes = Vec::new();
//! refund.write(&mut bytes).unwrap();
//!
//! // Decode raw bytes into an refund.
//! let refund = Refund::try_from(bytes)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Note
//!
//! If constructing a [`Refund`] for use with a [`ChannelManager`], use
//! [`ChannelManager::create_refund_builder`] instead of [`RefundBuilder::new`].
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
//! [`ChannelManager::create_refund_builder`]: crate::ln::channelmanager::ChannelManager::create_refund_builder

/// Builds a [`Refund`] for the \"offer for money\" flow.
///
/// See [module-level documentation] for usage.
///
/// [module-level documentation]: self
///
/// This is a view of the OffersMessageFlow whose method returned it, as that object was at the time:
/// later changes to the OffersMessageFlow do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
/// (One built by a constructor of its own borrows from no other object.)
#[derive(uniffi::Object)]
pub struct RefundBuilder {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed or consumed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<RefundBuilderLifetime>>>,
}
/// Names the native RefundBuilder at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct RefundBuilderLifetime;
impl crate::GuardLifetime for RefundBuilderLifetime {
	type Guard<'a> = lightning::offers::refund::RefundBuilder<'a, bitcoin::secp256k1::All>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::offers::refund::RefundBuilder<'static, bitcoin::secp256k1::All>) -> &'s lightning::offers::refund::RefundBuilder<'a, bitcoin::secp256k1::All> { guard }
}
#[uniffi::export]
impl RefundBuilder {
	/// Similar to [`RefundBuilder::new`] except, if [`RefundBuilder::path`] is called, the payer id
	/// is derived from the given [`ExpandedKey`] and nonce. This provides sender privacy by using a
	/// different payer id for each refund, assuming a different nonce is used.  Otherwise, the
	/// provided `node_id` is used for the payer id.
	///
	/// Also, sets the metadata when [`RefundBuilder::build`] is called such that it can be used by
	/// [`Bolt12Invoice::verify_using_metadata`] to determine if the invoice was produced for the
	/// refund given an [`ExpandedKey`].
	///
	/// The `payment_id` is encrypted in the metadata and should be unique. This ensures that only
	/// one invoice will be paid for the refund and that payments can be uniquely identified.
	///
	/// [`Bolt12Invoice::verify_using_metadata`]: crate::offers::invoice::Bolt12Invoice::verify_using_metadata
	/// [`ExpandedKey`]: crate::ln::inbound_payment::ExpandedKey
	#[uniffi::constructor]
	pub fn deriving_signing_pubkey(node_id: bitcoin::secp256k1::PublicKey, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, amount_msats: u64, payment_id: lightning::ln::channelmanager::PaymentId) -> Result<Self, crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut ret = <lightning::offers::refund::RefundBuilder<'_, bitcoin::secp256k1::All>>::deriving_signing_pubkey(node_id, &*expanded_key.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &bitcoin::secp256k1::global::SECP256K1, amount_msats, payment_id);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(Some(crate::OwnedGuard::unowned(res))) }),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Sets the [`Refund::description`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn description(self: std::sync::Arc<Self>, description: String) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.description(description))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Sets the [`Refund::absolute_expiry`] as seconds since the Unix epoch.
	///Any expiry that has already passed is valid and can be checked for using [`Refund::is_expired`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn absolute_expiry(self: std::sync::Arc<Self>, absolute_expiry: std::time::Duration) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.absolute_expiry(absolute_expiry))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Sets the [`Refund::issuer`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn issuer(self: std::sync::Arc<Self>, issuer: String) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.issuer(issuer))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Adds a blinded path to [`Refund::paths`]. Must include at least one path if only connected
	/// by private channels or if [`Refund::payer_signing_pubkey`] is not a public node id.
	///
	/// Successive calls to this method will add another blinded path. Caller is responsible for not
	/// adding duplicate paths.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn path(self: std::sync::Arc<Self>, path: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.path({ let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) }))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Sets the [`Refund::chain`] of the given [`Network`] for paying an invoice. If not
	/// called, [`Network::Bitcoin`] is assumed.
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn chain(self: std::sync::Arc<Self>, network: bitcoin::network::Network) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.chain(network))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Sets [`Refund::quantity`] of items. This is purely for informational purposes. It is useful
	/// when the refund pertains to a [`Bolt12Invoice`] that paid for more than one item from an
	/// [`Offer`] as specified by [`InvoiceRequest::quantity`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`InvoiceRequest::quantity`]: crate::offers::invoice_request::InvoiceRequest::quantity
	/// [`Offer`]: crate::offers::offer::Offer
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn quantity(self: std::sync::Arc<Self>, quantity: u64) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.quantity(quantity))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Sets the [`Refund::payer_note`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn payer_note(self: std::sync::Arc<Self>, payer_note: String) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used"); }
			let this_holder = this_lock.take().unwrap();
			match this_holder.try_map(|this, _| Ok::<_, core::convert::Infallible>(this.payer_note(payer_note))) {
				Ok(this_holder) => { *this_lock = Some(this_holder); },
				Err(never) => match never {},
			}
		}
		self
	}
	/// Builds a [`Refund`] after checking for valid semantics.
	pub fn build(&self) -> Result<std::sync::Arc<crate::lightning::offers::refund::Refund>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_holder = self.inner.write().unwrap().take();
		let this_holder = this_holder.expect("RefundBuilder was freed, or consumed by an earlier call, and can no longer be used");
		this_holder.consume(|mut this| {
			let mut ret = this.build();
			match ret {
				Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::refund::Refund { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) })),
				Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
			}
		})
	}
	/// Releases the native RefundBuilder and this view's share of the OffersMessageFlow it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
}

/// Builds a [`Refund`] for the \"offer for money\" flow.
///
/// See [module-level documentation] for usage.
///
/// [module-level documentation]: self
///
/// This is a view of the ChannelManager whose method returned it, as that object was at the time:
/// later changes to the ChannelManager do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
/// (One built by a constructor of its own borrows from no other object.)
#[derive(uniffi::Object)]
pub struct RefundMaybeWithDerivedMetadataBuilder {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<RefundMaybeWithDerivedMetadataBuilderLifetime>>>,
}
/// Names the native RefundMaybeWithDerivedMetadataBuilder at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct RefundMaybeWithDerivedMetadataBuilderLifetime;
impl crate::GuardLifetime for RefundMaybeWithDerivedMetadataBuilderLifetime {
	type Guard<'a> = lightning::offers::refund::RefundMaybeWithDerivedMetadataBuilder<'a>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::offers::refund::RefundMaybeWithDerivedMetadataBuilder<'static>) -> &'s lightning::offers::refund::RefundMaybeWithDerivedMetadataBuilder<'a> { guard }
}
#[uniffi::export]
impl RefundMaybeWithDerivedMetadataBuilder {
	/// Creates a new builder for a refund using the `signing_pubkey` for the public node id to send
	/// to if no [`Refund::paths`] are set. Otherwise, `signing_pubkey` may be a transient pubkey.
	///
	/// Additionally, sets the required (empty) [`Refund::description`], [`Refund::payer_metadata`],
	/// and [`Refund::amount_msats`].
	///
	/// # Note
	///
	/// If constructing a [`Refund`] for use with a [`ChannelManager`], use
	/// [`ChannelManager::create_refund_builder`] instead of [`RefundBuilder::new`].
	///
	/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
	/// [`ChannelManager::create_refund_builder`]: crate::ln::channelmanager::ChannelManager::create_refund_builder
	#[uniffi::constructor]
	pub fn new(metadata: Vec<u8>, signing_pubkey: bitcoin::secp256k1::PublicKey, amount_msats: u64) -> Result<Self, crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut ret = <lightning::offers::refund::RefundMaybeWithDerivedMetadataBuilder>::new(metadata, signing_pubkey, amount_msats);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(Some(crate::OwnedGuard::unowned(res))) }),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Similar to [`RefundBuilder::new`] except, if [`RefundBuilder::path`] is called, the payer id
	/// is derived from the given [`ExpandedKey`] and nonce. This provides sender privacy by using a
	/// different payer id for each refund, assuming a different nonce is used.  Otherwise, the
	/// provided `node_id` is used for the payer id.
	///
	/// Also, sets the metadata when [`RefundBuilder::build`] is called such that it can be used by
	/// [`Bolt12Invoice::verify_using_metadata`] to determine if the invoice was produced for the
	/// refund given an [`ExpandedKey`].
	///
	/// The `payment_id` is encrypted in the metadata and should be unique. This ensures that only
	/// one invoice will be paid for the refund and that payments can be uniquely identified.
	///
	/// [`Bolt12Invoice::verify_using_metadata`]: crate::offers::invoice::Bolt12Invoice::verify_using_metadata
	/// [`ExpandedKey`]: crate::ln::inbound_payment::ExpandedKey
	#[uniffi::constructor]
	pub fn deriving_signing_pubkey(node_id: bitcoin::secp256k1::PublicKey, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, amount_msats: u64, payment_id: lightning::ln::channelmanager::PaymentId) -> Result<Self, crate::lightning::offers::parse::Bolt12SemanticError> {
		let mut ret = <lightning::offers::refund::RefundMaybeWithDerivedMetadataBuilder>::deriving_signing_pubkey(node_id, &*expanded_key.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &bitcoin::secp256k1::global::SECP256K1, amount_msats, payment_id);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(Some(crate::OwnedGuard::unowned(res))) }),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Sets the [`Refund::description`].
	///
	/// Successive calls to this method will override the previous setting.
	pub fn description(&self, description: String) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.description(description);
			ret
		})
	}
	/// Sets the [`Refund::absolute_expiry`] as seconds since the Unix epoch.
	///Any expiry that has already passed is valid and can be checked for using [`Refund::is_expired`].
	///
	/// Successive calls to this method will override the previous setting.
	pub fn absolute_expiry(&self, absolute_expiry: std::time::Duration) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.absolute_expiry(absolute_expiry);
			ret
		})
	}
	/// Sets the [`Refund::issuer`].
	///
	/// Successive calls to this method will override the previous setting.
	pub fn issuer(&self, issuer: String) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.issuer(issuer);
			ret
		})
	}
	/// Adds a blinded path to [`Refund::paths`]. Must include at least one path if only connected
	/// by private channels or if [`Refund::payer_signing_pubkey`] is not a public node id.
	///
	/// Successive calls to this method will add another blinded path. Caller is responsible for not
	/// adding duplicate paths.
	pub fn path(&self, path: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.path({ let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) });
			ret
		})
	}
	/// Sets the [`Refund::chain`] of the given [`Network`] for paying an invoice. If not
	/// called, [`Network::Bitcoin`] is assumed.
	///
	/// Successive calls to this method will override the previous setting.
	pub fn chain(&self, network: bitcoin::network::Network) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.chain(network);
			ret
		})
	}
	/// Sets [`Refund::quantity`] of items. This is purely for informational purposes. It is useful
	/// when the refund pertains to a [`Bolt12Invoice`] that paid for more than one item from an
	/// [`Offer`] as specified by [`InvoiceRequest::quantity`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`InvoiceRequest::quantity`]: crate::offers::invoice_request::InvoiceRequest::quantity
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn quantity(&self, quantity: u64) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.quantity(quantity);
			ret
		})
	}
	/// Sets the [`Refund::payer_note`].
	///
	/// Successive calls to this method will override the previous setting.
	pub fn payer_note(&self, payer_note: String) {
		let mut this_lock = self.inner.write().unwrap();
		if this_lock.is_none() { drop(this_lock); panic!("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used"); }
		this_lock.as_mut().unwrap().with_mut(|this_guard| {
			let mut ret = this_guard.payer_note(payer_note);
			ret
		})
	}
	/// Builds a [`Refund`] after checking for valid semantics.
	pub fn build(&self) -> Result<std::sync::Arc<crate::lightning::offers::refund::Refund>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used").get();
		let mut this = Clone::clone(this_guard);
		let mut ret = this.build();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::refund::Refund { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) })),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Releases the native RefundMaybeWithDerivedMetadataBuilder and this view's share of the ChannelManager it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
	/// Creates a copy of this RefundMaybeWithDerivedMetadataBuilder: a new, independent object holding a clone of the native
	/// value, which borrows from (and keeps alive) what this one borrows from. Later changes to
	/// either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let this_lock = self.inner.read().unwrap();
		let native_copy = this_lock.as_ref().expect("RefundMaybeWithDerivedMetadataBuilder was freed and can no longer be used").derive(|this_guard, _| Clone::clone(this_guard));
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(Some(native_copy)) })
	}
}

/// A `Refund` is a request to send an [`Bolt12Invoice`] without a preceding [`Offer`].
///
/// Typically, after an invoice is paid, the recipient may publish a refund allowing the sender to
/// recoup their funds. A refund may be used more generally as an \"offer for money\", such as with a
/// bitcoin ATM.
///
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct Refund {
	/// The underlying native Rust object, shared with the views borrowing from it: whatever
	/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under
	/// a live view
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::offers::refund::Refund>>,
}
impl core::fmt::Debug for Refund {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&**self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Refund {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&**self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Refund {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&**self.inner.read().unwrap(), &**other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Refund {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&**self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Refund {
	/// Serialize the Refund object into a byte array which can be read by Refund::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&**self.inner.read().unwrap())
	}
	/// Read a Refund from a byte array, created by Refund::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::refund::Refund as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Parse a Refund from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::refund::Refund as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// Creates a copy of this Refund: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&**self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(native_copy)) })
	}
	/// A complete description of the purpose of the refund. Intended to be displayed to the user
	/// but with the caveat that it has not been verified in any way.
	pub fn description(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		format!("{}", ret)
	}
	/// Duration since the Unix epoch when an invoice should no longer be sent.
	///
	/// If `None`, the refund does not expire.
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// Whether the refund has expired.
	pub fn is_expired(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired();
		ret
	}
	/// Whether the refund has expired given the duration since the Unix epoch.
	pub fn is_expired_no_std(&self, duration_since_epoch: std::time::Duration) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_expired_no_std(duration_since_epoch);
		ret
	}
	/// The issuer of the refund, possibly beginning with `user@domain` or `domain`. Intended to be
	/// displayed to the user but with the caveat that it has not been verified in any way.
	pub fn issuer(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Paths to the sender originating from publicly reachable nodes. Blinded paths provide sender
	/// privacy by obfuscating its node id.
	///
	/// The returned value is a copy: changing it does not change this Refund.
	pub fn paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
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
	/// A chain that the refund is valid for.
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// The amount to refund in msats (i.e., the minimum lightning-payable unit for [`chain`]).
	///
	/// [`chain`]: Self::chain
	pub fn amount_msats(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_msats();
		ret
	}
	/// Features pertaining to requesting an invoice.
	///
	/// The returned value is a copy: changing it does not change this Refund.
	pub fn features(&self) -> std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.features();
		std::sync::Arc::new(crate::lightning_types::features::InvoiceRequestFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The quantity of an item that refund is for.
	pub fn quantity(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.quantity();
		ret.map(|inner_ret| inner_ret)
	}
	/// A public node id to send to in the case where there are no [`paths`]. Otherwise, a possibly
	/// transient pubkey.
	///
	/// [`paths`]: Self::paths
	pub fn payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_signing_pubkey();
		ret
	}
	/// Payer provided note to include in the invoice.
	pub fn payer_note(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_note();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Creates an [`InvoiceBuilder`] for the refund with the given required fields and using the
	/// [`Duration`] since [`std::time::SystemTime::UNIX_EPOCH`] as the creation time.
	///
	/// See [`Refund::respond_with_no_std`] for further details where the aforementioned creation
	/// time is used for the `created_at` parameter.
	///
	/// [`Duration`]: core::time::Duration
	///
	/// The returned InvoiceWithExplicitSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_with(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash, signing_pubkey: bitcoin::secp256k1::PublicKey) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::refund::Refund| {
			let mut ret = view_this.respond_with(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash, signing_pubkey);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceBuilder`] for the refund with the given required fields.
	///
	/// Unless [`InvoiceBuilder::relative_expiry`] is set, the invoice will expire two hours after
	/// `created_at`, which is used to set [`Bolt12Invoice::created_at`].
	///Useful for non-`std` builds where [`std::time::SystemTime`] is not available.
	///
	/// The caller is expected to remember the preimage of `payment_hash` in order to
	/// claim a payment for the invoice.
	///
	/// The `signing_pubkey` is required to sign the invoice since refunds are not in response to an
	/// offer, which does have a `signing_pubkey`.
	///
	/// The `payment_paths` parameter is useful for maintaining the payment recipient's privacy. It
	/// must contain one or more elements ordered from most-preferred to least-preferred, if there's
	/// a preference. Note, however, that any privacy is lost if a public node id is used for
	/// `signing_pubkey`.
	///
	/// Errors if the request contains unknown required features.
	///
	/// [`Bolt12Invoice::created_at`]: crate::offers::invoice::Bolt12Invoice::created_at
	///
	/// The returned InvoiceWithExplicitSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_with_no_std(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash, signing_pubkey: bitcoin::secp256k1::PublicKey, created_at: std::time::Duration) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::refund::Refund| {
			let mut ret = view_this.respond_with_no_std(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash, signing_pubkey, created_at);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithExplicitSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceBuilder`] for the refund using the given required fields and that uses
	/// derived signing keys to sign the [`Bolt12Invoice`].
	///
	/// See [`Refund::respond_with`] for further details.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	///
	/// The returned InvoiceWithDerivedSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_using_derived_keys(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::refund::Refund| {
			let mut ret = view_this.respond_using_derived_keys(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash, &*expanded_key.inner.read().unwrap(), Clone::clone(&*entropy_source));
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Creates an [`InvoiceBuilder`] for the refund using the given required fields and that uses
	/// derived signing keys to sign the [`Bolt12Invoice`].
	///
	/// See [`Refund::respond_with_no_std`] for further details.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	///
	/// The returned InvoiceWithDerivedSigningPubkeyBuilder is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn respond_using_derived_keys_no_std(&self, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, payment_hash: lightning_types::payment::PaymentHash, created_at: std::time::Duration, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Result<std::sync::Arc<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilderLifetime>::try_new(view_owner, |view_this: &lightning::offers::refund::Refund| {
			let mut ret = view_this.respond_using_derived_keys_no_std(payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payment_hash, created_at, &*expanded_key.inner.read().unwrap(), Clone::clone(&*entropy_source));
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(e) => Err(Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e))) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::offers::invoice::InvoiceWithDerivedSigningPubkeyBuilder { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Tries to convert a Bytes into a Refund (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::refund::Refund as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// The `[u8]` which this Refund can be borrowed as (the native type's
	/// `AsRef<[u8]>` implementation).
	pub fn as_bytes(&self) -> Vec<u8> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::offers::refund::Refund as core::convert::AsRef<[u8]>>::as_ref(&**this_guard);
		ret.iter().map(|inner_val| *inner_val).collect()
	}
}
