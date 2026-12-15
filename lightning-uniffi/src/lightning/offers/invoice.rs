// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and encoding for `invoice` messages.
//!
//! A [`Bolt12Invoice`] can be built from a parsed [`InvoiceRequest`] for the \"offer to be paid\"
//! flow or from a [`Refund`] as an \"offer for money\" flow. The expected recipient of the payment
//! then sends the invoice to the intended payer, who will then pay it.
//!
//! The payment recipient must include a [`PaymentHash`], so as to reveal the preimage upon payment
//! receipt, and one or more [`BlindedPaymentPath`]s for the payer to use when sending the payment.
//!
//! ```
//! extern crate bitcoin;
//! extern crate lightning;
//!
//! use bitcoin::hashes::Hash;
//! use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
//! use core::convert::TryFrom;
//! use lightning::offers::invoice::UnsignedBolt12Invoice;
//! use lightning::offers::invoice_request::InvoiceRequest;
//! use lightning::offers::refund::Refund;
//! use lightning::util::ser::Writeable;
//!
//! # use lightning::types::payment::PaymentHash;
//! # use lightning::offers::invoice::{ExplicitSigningPubkey, InvoiceBuilder};
//! # use lightning::blinded_path::payment::{BlindedPayInfo, BlindedPaymentPath};
//! #
//! # fn create_payment_paths() -> Vec<BlindedPaymentPath> { unimplemented!() }
//! # fn create_payment_hash() -> PaymentHash { unimplemented!() }
//! #
//! # fn parse_invoice_request(bytes: Vec<u8>) -> Result<(), lightning::offers::parse::Bolt12ParseError> {
//! let payment_paths = create_payment_paths();
//! let payment_hash = create_payment_hash();
//! let secp_ctx = Secp256k1::new();
//! let keys = Keypair::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32])?);
//! let pubkey = PublicKey::from(keys);
//! let wpubkey_hash = bitcoin::key::PublicKey::new(pubkey).wpubkey_hash().unwrap();
//! let mut buffer = Vec::new();
//!
//! // Invoice for the \"offer to be paid\" flow.
//! # <InvoiceBuilder<ExplicitSigningPubkey>>::from(
//! InvoiceRequest::try_from(bytes)?
//!
//!    .respond_with(payment_paths, payment_hash)?
//!
//! # )
//!     .relative_expiry(3600)
//!     .allow_mpp()
//!     .fallback_v0_p2wpkh(&wpubkey_hash)
//!     .build()?
//!     .sign(|message: &UnsignedBolt12Invoice|
//!         Ok(secp_ctx.sign_schnorr_no_aux_rand(message.as_ref().as_digest(), &keys))
//!     )
//!     .expect(\"failed verifying signature\")
//!     .write(&mut buffer)
//!     .unwrap();
//! # Ok(())
//! # }
//!
//! # fn parse_refund(bytes: Vec<u8>) -> Result<(), lightning::offers::parse::Bolt12ParseError> {
//! # let payment_paths = create_payment_paths();
//! # let payment_hash = create_payment_hash();
//! # let secp_ctx = Secp256k1::new();
//! # let keys = Keypair::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32])?);
//! # let pubkey = PublicKey::from(keys);
//! # let wpubkey_hash = bitcoin::key::PublicKey::new(pubkey).wpubkey_hash().unwrap();
//! # let mut buffer = Vec::new();
//!
//! // Invoice for the \"offer for money\" flow.
//! # <InvoiceBuilder<ExplicitSigningPubkey>>::from(
//! \"lnr1qcp4256ypq\"
//!     .parse::<Refund>()?
//!
//!    .respond_with(payment_paths, payment_hash, pubkey)?
//!
//! # )
//!     .relative_expiry(3600)
//!     .allow_mpp()
//!     .fallback_v0_p2wpkh(&wpubkey_hash)
//!     .build()?
//!     .sign(|message: &UnsignedBolt12Invoice|
//!         Ok(secp_ctx.sign_schnorr_no_aux_rand(message.as_ref().as_digest(), &keys))
//!     )
//!     .expect(\"failed verifying signature\")
//!     .write(&mut buffer)
//!     .unwrap();
//! # Ok(())
//! # }
//!
//! ```

/// Builds a [`Bolt12Invoice`] from either:
/// - an [`InvoiceRequest`] for the \"offer to be paid\" flow or
/// - a [`Refund`] for the \"offer for money\" flow.
///
/// See [module-level documentation] for usage.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Refund`]: crate::offers::refund::Refund
/// [module-level documentation]: self
///
/// This borrows from the object whose method returned it (VerifiedInvoiceRequest or Refund),
/// as that object was at the time: later changes to it do not show through. It keeps that
/// value alive until it is freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct InvoiceBuilderDerivedSigningPubkey {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<InvoiceBuilderDerivedSigningPubkeyLifetime>>>,
}
/// Names the native InvoiceBuilderDerivedSigningPubkey at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct InvoiceBuilderDerivedSigningPubkeyLifetime;
impl crate::GuardLifetime for InvoiceBuilderDerivedSigningPubkeyLifetime {
	type Guard<'a> = lightning::offers::invoice::InvoiceBuilder<'a, lightning::offers::invoice::DerivedSigningPubkey>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::offers::invoice::InvoiceBuilder<'static, lightning::offers::invoice::DerivedSigningPubkey>) -> &'s lightning::offers::invoice::InvoiceBuilder<'a, lightning::offers::invoice::DerivedSigningPubkey> { guard }
}
#[uniffi::export]
impl InvoiceBuilderDerivedSigningPubkey {
	/// Builds a signed [`Bolt12Invoice`] after checking for valid semantics.
	pub fn build_and_sign(&self) -> Result<std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used").get();
		let mut this = Clone::clone(this_guard);
		let mut ret = this.build_and_sign(&bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	///Sets the [`Bolt12Invoice::relative_expiry`]
	///as seconds since [`Bolt12Invoice::created_at`].
	///Any expiry that has already passed is valid and can be checked for using
	///[`Bolt12Invoice::is_expired`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn relative_expiry(self: std::sync::Arc<Self>, relative_expiry_secs: u32) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).relative_expiry(relative_expiry_secs);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2WSH address to [`Bolt12Invoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2WSH addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v0_p2wsh(self: std::sync::Arc<Self>, script_hash: bitcoin::WScriptHash) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v0_p2wsh(&script_hash);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2WPKH address to [`Bolt12Invoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2WPKH addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v0_p2wpkh(self: std::sync::Arc<Self>, pubkey_hash: bitcoin::WPubkeyHash) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v0_p2wpkh(&pubkey_hash);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2TR address to [`Bolt12Invoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2TR addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v1_p2tr_tweaked(self: std::sync::Arc<Self>, output_key: bitcoin::key::TweakedPublicKey) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v1_p2tr_tweaked(&output_key);
				*this_guard = ret;
			});
		}
		self
	}
	///Sets [`Bolt12Invoice::invoice_features`]
	///to indicate MPP may be used. Otherwise, MPP is disallowed.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn allow_mpp(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).allow_mpp();
				*this_guard = ret;
			});
		}
		self
	}
	///Sets [`Bolt12Invoice::invoice_features`]
	///to indicate MPP must not be used.
	///
	/// This only controls what the invoice advertises. It does not enforce single-HTLC receipt.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn disallow_mpp(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).disallow_mpp();
				*this_guard = ret;
			});
		}
		self
	}
	/// Releases the native InvoiceBuilderDerivedSigningPubkey and its share of the object it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
	/// Creates a copy of this InvoiceBuilderDerivedSigningPubkey: a new, independent object holding a clone of the native
	/// value, which borrows from (and keeps alive) what this one borrows from. Later changes to
	/// either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let this_lock = self.inner.read().unwrap();
		let native_copy = this_lock.as_ref().expect("InvoiceBuilderDerivedSigningPubkey was freed and can no longer be used").derive(|this_guard, _| Clone::clone(this_guard));
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(Some(native_copy)) })
	}
}

/// Builds a [`Bolt12Invoice`] from either:
/// - an [`InvoiceRequest`] for the \"offer to be paid\" flow or
/// - a [`Refund`] for the \"offer for money\" flow.
///
/// See [module-level documentation] for usage.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Refund`]: crate::offers::refund::Refund
/// [module-level documentation]: self
///
/// This borrows from the object whose method returned it (InvoiceRequest, VerifiedInvoiceRequest or Refund),
/// as that object was at the time: later changes to it do not show through. It keeps that
/// value alive until it is freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct InvoiceBuilderExplicitSigningPubkey {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<InvoiceBuilderExplicitSigningPubkeyLifetime>>>,
}
/// Names the native InvoiceBuilderExplicitSigningPubkey at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct InvoiceBuilderExplicitSigningPubkeyLifetime;
impl crate::GuardLifetime for InvoiceBuilderExplicitSigningPubkeyLifetime {
	type Guard<'a> = lightning::offers::invoice::InvoiceBuilder<'a, lightning::offers::invoice::ExplicitSigningPubkey>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::offers::invoice::InvoiceBuilder<'static, lightning::offers::invoice::ExplicitSigningPubkey>) -> &'s lightning::offers::invoice::InvoiceBuilder<'a, lightning::offers::invoice::ExplicitSigningPubkey> { guard }
}
#[uniffi::export]
impl InvoiceBuilderExplicitSigningPubkey {
	/// Builds an unsigned [`Bolt12Invoice`] after checking for valid semantics. It can be signed by
	/// [`UnsignedBolt12Invoice::sign`].
	pub fn build(&self) -> Result<std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used").get();
		let mut this = Clone::clone(this_guard);
		let mut ret = this.build();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice::UnsignedBolt12Invoice { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	///Sets the [`Bolt12Invoice::relative_expiry`]
	///as seconds since [`Bolt12Invoice::created_at`].
	///Any expiry that has already passed is valid and can be checked for using
	///[`Bolt12Invoice::is_expired`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn relative_expiry(self: std::sync::Arc<Self>, relative_expiry_secs: u32) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).relative_expiry(relative_expiry_secs);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2WSH address to [`Bolt12Invoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2WSH addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v0_p2wsh(self: std::sync::Arc<Self>, script_hash: bitcoin::WScriptHash) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v0_p2wsh(&script_hash);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2WPKH address to [`Bolt12Invoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2WPKH addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v0_p2wpkh(self: std::sync::Arc<Self>, pubkey_hash: bitcoin::WPubkeyHash) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v0_p2wpkh(&pubkey_hash);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2TR address to [`Bolt12Invoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2TR addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v1_p2tr_tweaked(self: std::sync::Arc<Self>, output_key: bitcoin::key::TweakedPublicKey) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v1_p2tr_tweaked(&output_key);
				*this_guard = ret;
			});
		}
		self
	}
	///Sets [`Bolt12Invoice::invoice_features`]
	///to indicate MPP may be used. Otherwise, MPP is disallowed.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn allow_mpp(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).allow_mpp();
				*this_guard = ret;
			});
		}
		self
	}
	///Sets [`Bolt12Invoice::invoice_features`]
	///to indicate MPP must not be used.
	///
	/// This only controls what the invoice advertises. It does not enforce single-HTLC receipt.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn disallow_mpp(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).disallow_mpp();
				*this_guard = ret;
			});
		}
		self
	}
	/// Releases the native InvoiceBuilderExplicitSigningPubkey and its share of the object it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
	/// Creates a copy of this InvoiceBuilderExplicitSigningPubkey: a new, independent object holding a clone of the native
	/// value, which borrows from (and keeps alive) what this one borrows from. Later changes to
	/// either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let this_lock = self.inner.read().unwrap();
		let native_copy = this_lock.as_ref().expect("InvoiceBuilderExplicitSigningPubkey was freed and can no longer be used").derive(|this_guard, _| Clone::clone(this_guard));
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(Some(native_copy)) })
	}
}

/// A semantically valid [`Bolt12Invoice`] that hasn't been signed.
///
/// # Serialization
///
/// This is serialized as a TLV stream, which includes TLV records from the originating message. As
/// such, it may include unknown, odd TLV records.
#[derive(uniffi::Object)]
pub struct UnsignedBolt12Invoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::invoice::UnsignedBolt12Invoice>,
}
#[uniffi::export]
impl UnsignedBolt12Invoice {
	/// Serialize the UnsignedBolt12Invoice object into a byte array which can be read by UnsignedBolt12Invoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Creates a copy of this UnsignedBolt12Invoice: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the [`TaggedHash`] of the invoice to sign.
	///
	/// The returned value is a copy: changing it does not change this UnsignedBolt12Invoice.
	pub fn tagged_hash(&self) -> std::sync::Arc<crate::lightning::offers::merkle::TaggedHash> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tagged_hash();
		std::sync::Arc::new(crate::lightning::offers::merkle::TaggedHash { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Signs the [`TaggedHash`] of the invoice using the given function.
	///
	/// Note: The hash computation may have included unknown, odd TLV records.
	pub fn sign(&self, sign: std::sync::Arc<crate::lightning::offers::invoice::AnySignBolt12InvoiceFn>) -> Result<std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>, crate::lightning::offers::merkle::SignError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.sign(Clone::clone(&*sign));
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::merkle::SignError::from_native(&e)),
		}
	}
	/// Paths to the recipient originating from publicly reachable nodes, including information
	/// needed for routing payments across them.
	///
	/// Blinded paths provide recipient privacy by obfuscating its node id. Note, however, that this
	/// privacy is lost if a public node id is used for
	///[`UnsignedBolt12Invoice::signing_pubkey`].
	///
	/// The returned value is a copy: changing it does not change this UnsignedBolt12Invoice.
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
	///[`UnsignedBolt12Invoice::created_at`]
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
	/// The returned value is a copy: changing it does not change this UnsignedBolt12Invoice.
	pub fn invoice_features(&self) -> std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_features();
		std::sync::Arc::new(crate::lightning_types::features::Bolt12InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// A typically transient public key corresponding to the key used to sign the invoice.
	///
	/// If the invoices was created in response to an [`Offer`], then this will be:
	/// - [`Offer::issuer_signing_pubkey`] if it's `Some`, otherwise
	/// - the final blinded node id from a [`BlindedMessagePath`] in [`Offer::paths`] if `None`.
	///
	/// If the invoice was created in response to a [`Refund`], then it is a valid pubkey chosen by
	/// the recipient.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	/// [`Refund`]: crate::offers::refund::Refund
	pub fn signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signing_pubkey();
		ret
	}
	/// Whether the invoice was created in response to a [`Refund`].
	pub fn is_for_refund(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_for_refund();
		ret
	}
	/// Whether the invoice was created in response to an [`InvoiceRequest`] created from an
	/// [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn is_for_offer(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_for_offer();
		ret
	}
	/// The chains that may be used when paying a requested invoice.
	///
	/// From [`Offer::chains`]; `None` if the invoice was created in response to a [`Refund`].
	///
	/// [`Offer::chains`]: crate::offers::offer::Offer::chains
	pub fn offer_chains(&self) -> Option<Vec<bitcoin::constants::ChainHash>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_chains();
		ret.map(|inner_ret| inner_ret.into_iter().map(|inner_ret| inner_ret).collect())
	}
	/// The chain that must be used when paying the invoice; selected from [`offer_chains`] if the
	/// invoice originated from an offer.
	///
	/// From [`InvoiceRequest::chain`] or [`Refund::chain`].
	///
	/// [`offer_chains`]: Self::offer_chains
	/// [`InvoiceRequest::chain`]: crate::offers::invoice_request::InvoiceRequest::chain
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// Opaque bytes set by the originating [`Offer`].
	///
	/// From [`Offer::metadata`]; `None` if the invoice was created in response to a [`Refund`] or
	/// if the [`Offer`] did not set it.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::metadata`]: crate::offers::offer::Offer::metadata
	pub fn metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// The minimum amount required for a successful payment of a single item.
	///
	/// From [`Offer::amount`]; `None` if the invoice was created in response to a [`Refund`] or if
	/// the [`Offer`] did not set it.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::amount`]: crate::offers::offer::Offer::amount
	pub fn amount(&self) -> Option<crate::lightning::offers::offer::Amount> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount();
		ret.map(|inner_ret| crate::lightning::offers::offer::Amount::from_native(&inner_ret))
	}
	/// Features pertaining to the originating [`Offer`].
	///
	/// From [`Offer::offer_features`]; `None` if the invoice was created in response to a
	/// [`Refund`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::offer_features`]: crate::offers::offer::Offer::offer_features
	///
	/// The returned value is a copy: changing it does not change this UnsignedBolt12Invoice.
	pub fn offer_features(&self) -> Option<std::sync::Arc<crate::lightning_types::features::OfferFeatures>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_features();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::OfferFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// A complete description of the purpose of the originating offer or refund.
	///
	/// From [`Offer::description`] or [`Refund::description`].
	///
	/// [`Offer::description`]: crate::offers::offer::Offer::description
	pub fn description(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Duration since the Unix epoch when an invoice should no longer be requested.
	///
	/// From [`Offer::absolute_expiry`] or [`Refund::absolute_expiry`].
	///
	/// [`Offer::absolute_expiry`]: crate::offers::offer::Offer::absolute_expiry
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// The issuer of the offer or refund.
	///
	/// From [`Offer::issuer`] or [`Refund::issuer`].
	///
	/// [`Offer::issuer`]: crate::offers::offer::Offer::issuer
	pub fn issuer(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Paths to the recipient originating from publicly reachable nodes.
	///
	/// From [`Offer::paths`] or [`Refund::paths`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	///
	/// The returned value is a copy: changing it does not change this UnsignedBolt12Invoice.
	pub fn message_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.message_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The quantity of items supported.
	///
	/// From [`Offer::supported_quantity`]; `None` if the invoice was created in response to a
	/// [`Refund`].
	///
	/// [`Offer::supported_quantity`]: crate::offers::offer::Offer::supported_quantity
	pub fn supported_quantity(&self) -> Option<crate::lightning::offers::offer::Quantity> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		ret.map(|inner_ret| crate::lightning::offers::offer::Quantity::from_native(&inner_ret))
	}
	/// The public key used by the recipient to sign invoices.
	///
	/// From [`Offer::issuer_signing_pubkey`] and may be `None`; also `None` if the invoice was
	/// created in response to a [`Refund`].
	///
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	pub fn issuer_signing_pubkey(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer_signing_pubkey();
		ret.map(|inner_ret| inner_ret)
	}
	/// An unpredictable series of bytes from the payer.
	///
	/// From [`InvoiceRequest::payer_metadata`] or [`Refund::payer_metadata`].
	pub fn payer_metadata(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_metadata();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Features pertaining to requesting an invoice.
	///
	/// From [`InvoiceRequest::invoice_request_features`] or [`Refund::features`].
	///
	/// The returned value is a copy: changing it does not change this UnsignedBolt12Invoice.
	pub fn invoice_request_features(&self) -> std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_request_features();
		std::sync::Arc::new(crate::lightning_types::features::InvoiceRequestFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The quantity of items requested or refunded for.
	///
	/// From [`InvoiceRequest::quantity`] or [`Refund::quantity`].
	pub fn quantity(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.quantity();
		ret.map(|inner_ret| inner_ret)
	}
	/// A possibly transient pubkey used to sign the invoice request or to send an invoice for a
	/// refund in case there are no [`message_paths`].
	///
	/// [`message_paths`]: Self::message_paths
	pub fn payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_signing_pubkey();
		ret
	}
	/// A payer-provided note reflected back in the invoice.
	///
	/// From [`InvoiceRequest::payer_note`] or [`Refund::payer_note`].
	pub fn payer_note(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_note();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// SHA256 hash of the payment preimage that will be given in return for paying the invoice.
	pub fn payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_hash();
		ret
	}
	/// The minimum amount required for a successful payment of the invoice.
	pub fn amount_msats(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_msats();
		ret
	}
	/// Tries to convert a Bytes into a UnsignedBolt12Invoice (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::invoice::UnsignedBolt12Invoice as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
	/// The `TaggedHash` which this UnsignedBolt12Invoice can be borrowed as (the native type's
	/// `AsRef<TaggedHash>` implementation).
	///
	/// The returned value is a copy: changing it does not change this UnsignedBolt12Invoice.
	pub fn as_tagged_hash(&self) -> std::sync::Arc<crate::lightning::offers::merkle::TaggedHash> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::offers::invoice::UnsignedBolt12Invoice as core::convert::AsRef<lightning::offers::merkle::TaggedHash>>::as_ref(&*this_guard);
		std::sync::Arc::new(crate::lightning::offers::merkle::TaggedHash { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

/// A function for signing an [`UnsignedBolt12Invoice`].
///
/// (This is the interface implementations of SignBolt12InvoiceFn written against these bindings implement. An
/// implementation is wrapped in an [`AnySignBolt12InvoiceFn`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnySignBolt12InvoiceFn`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait SignBolt12InvoiceFn: Send + Sync {
	/// Signs a [`TaggedHash`] computed over the merkle root of `message`'s TLV stream.
	fn sign_invoice(&self, message: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of SignBolt12InvoiceFn, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct SignBolt12InvoiceFnAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SignBolt12InvoiceFn>,
}
impl lightning::offers::invoice::SignBolt12InvoiceFn for SignBolt12InvoiceFnAdapter {
	fn sign_invoice(&self, message: &lightning::offers::invoice::UnsignedBolt12Invoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = self.inner.sign_invoice(std::sync::Arc::new(crate::lightning::offers::invoice::UnsignedBolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(message)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of SignBolt12InvoiceFn an [`AnySignBolt12InvoiceFn`] holds: a (possibly foreign-language) implementation
/// of the [`SignBolt12InvoiceFn`] trait, called through its adapter.
/// This is what native code generic over a SignBolt12InvoiceFn is instantiated with (through the [`AnySignBolt12InvoiceFn`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum SignBolt12InvoiceFnImpl {
	/// A (possibly foreign-language) implementation of [`SignBolt12InvoiceFn`]
	Foreign(SignBolt12InvoiceFnAdapter),
}
impl lightning::offers::invoice::SignBolt12InvoiceFn for SignBolt12InvoiceFnImpl {
	#[inline]
	fn sign_invoice(&self, message: &lightning::offers::invoice::UnsignedBolt12Invoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		match self {
			SignBolt12InvoiceFnImpl::Foreign(this_impl) => lightning::offers::invoice::SignBolt12InvoiceFn::sign_invoice(this_impl, message),
		}
	}
}

/// Some implementation of SignBolt12InvoiceFn: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`SignBolt12InvoiceFn`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnySignBolt12InvoiceFn` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the
/// `AnySignBolt12InvoiceFn` itself right after passing it on. An implementation must not store an
/// `AnySignBolt12InvoiceFn` of itself, nor anything else which holds it - directly or through other
/// objects: neither would ever be freed. Make the `AnySignBolt12InvoiceFn` where it is passed
/// instead. An implementation which needs an object it was given to holds a weak reference (of its
/// language) to the very object the application keeps, or releases its reference at shutdown. See
/// "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnySignBolt12InvoiceFn {
	/// The implementation held
	pub(crate) inner: SignBolt12InvoiceFnImpl,
}
impl core::ops::Deref for AnySignBolt12InvoiceFn {
	type Target = SignBolt12InvoiceFnImpl;
	fn deref(&self) -> &SignBolt12InvoiceFnImpl { &self.inner }
}
impl lightning::offers::invoice::SignBolt12InvoiceFn for AnySignBolt12InvoiceFn {
	#[inline]
	fn sign_invoice(&self, message: &lightning::offers::invoice::UnsignedBolt12Invoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		lightning::offers::invoice::SignBolt12InvoiceFn::sign_invoice(&self.inner, message)
	}
}
#[uniffi::export]
impl AnySignBolt12InvoiceFn {
	/// Wraps an implementation of the [`SignBolt12InvoiceFn`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnySignBolt12InvoiceFn` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn SignBolt12InvoiceFn>) -> Self {
		Self { inner: SignBolt12InvoiceFnImpl::Foreign(SignBolt12InvoiceFnAdapter { inner: implementation }) }
	}
	/// Signs a [`TaggedHash`] computed over the merkle root of `message`'s TLV stream.
	pub fn sign_invoice(&self, message: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError> {
		let mut ret = lightning::offers::invoice::SignBolt12InvoiceFn::sign_invoice(&self.inner, &*message.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// A `Bolt12Invoice` is a payment request, typically corresponding to an [`Offer`] or a [`Refund`].
///
/// An invoice may be sent in response to an [`InvoiceRequest`] in the case of an offer or sent
/// directly after scanning a refund. It includes all the information needed to pay a recipient.
///
/// [`Offer`]: crate::offers::offer::Offer
/// [`Refund`]: crate::offers::refund::Refund
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Bolt12Invoice {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::invoice::Bolt12Invoice>,
}
impl core::fmt::Debug for Bolt12Invoice {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Bolt12Invoice {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Bolt12Invoice {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Bolt12Invoice {
	/// Serialize the Bolt12Invoice object into a byte array which can be read by Bolt12Invoice::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt12Invoice from a byte array, created by Bolt12Invoice::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::invoice::Bolt12Invoice as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this Bolt12Invoice: a new, independent object holding a clone of the native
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
	///[`Bolt12Invoice::signing_pubkey`].
	///
	/// The returned value is a copy: changing it does not change this Bolt12Invoice.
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
	///[`Bolt12Invoice::created_at`]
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
	/// The returned value is a copy: changing it does not change this Bolt12Invoice.
	pub fn invoice_features(&self) -> std::sync::Arc<crate::lightning_types::features::Bolt12InvoiceFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_features();
		std::sync::Arc::new(crate::lightning_types::features::Bolt12InvoiceFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// A typically transient public key corresponding to the key used to sign the invoice.
	///
	/// If the invoices was created in response to an [`Offer`], then this will be:
	/// - [`Offer::issuer_signing_pubkey`] if it's `Some`, otherwise
	/// - the final blinded node id from a [`BlindedMessagePath`] in [`Offer::paths`] if `None`.
	///
	/// If the invoice was created in response to a [`Refund`], then it is a valid pubkey chosen by
	/// the recipient.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	/// [`Refund`]: crate::offers::refund::Refund
	pub fn signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signing_pubkey();
		ret
	}
	/// Whether the invoice was created in response to a [`Refund`].
	pub fn is_for_refund(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_for_refund();
		ret
	}
	/// Whether the invoice was created in response to an [`InvoiceRequest`] created from an
	/// [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn is_for_offer(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_for_offer();
		ret
	}
	/// The chains that may be used when paying a requested invoice.
	///
	/// From [`Offer::chains`]; `None` if the invoice was created in response to a [`Refund`].
	///
	/// [`Offer::chains`]: crate::offers::offer::Offer::chains
	pub fn offer_chains(&self) -> Option<Vec<bitcoin::constants::ChainHash>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_chains();
		ret.map(|inner_ret| inner_ret.into_iter().map(|inner_ret| inner_ret).collect())
	}
	/// The chain that must be used when paying the invoice; selected from [`offer_chains`] if the
	/// invoice originated from an offer.
	///
	/// From [`InvoiceRequest::chain`] or [`Refund::chain`].
	///
	/// [`offer_chains`]: Self::offer_chains
	/// [`InvoiceRequest::chain`]: crate::offers::invoice_request::InvoiceRequest::chain
	pub fn chain(&self) -> bitcoin::constants::ChainHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.chain();
		ret
	}
	/// Opaque bytes set by the originating [`Offer`].
	///
	/// From [`Offer::metadata`]; `None` if the invoice was created in response to a [`Refund`] or
	/// if the [`Offer`] did not set it.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::metadata`]: crate::offers::offer::Offer::metadata
	pub fn metadata(&self) -> Option<Vec<u8>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.metadata();
		ret.map(|inner_val| inner_val.clone())
	}
	/// The minimum amount required for a successful payment of a single item.
	///
	/// From [`Offer::amount`]; `None` if the invoice was created in response to a [`Refund`] or if
	/// the [`Offer`] did not set it.
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::amount`]: crate::offers::offer::Offer::amount
	pub fn amount(&self) -> Option<crate::lightning::offers::offer::Amount> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount();
		ret.map(|inner_ret| crate::lightning::offers::offer::Amount::from_native(&inner_ret))
	}
	/// Features pertaining to the originating [`Offer`].
	///
	/// From [`Offer::offer_features`]; `None` if the invoice was created in response to a
	/// [`Refund`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`Offer::offer_features`]: crate::offers::offer::Offer::offer_features
	///
	/// The returned value is a copy: changing it does not change this Bolt12Invoice.
	pub fn offer_features(&self) -> Option<std::sync::Arc<crate::lightning_types::features::OfferFeatures>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_features();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::OfferFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// A complete description of the purpose of the originating offer or refund.
	///
	/// From [`Offer::description`] or [`Refund::description`].
	///
	/// [`Offer::description`]: crate::offers::offer::Offer::description
	pub fn description(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.description();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Duration since the Unix epoch when an invoice should no longer be requested.
	///
	/// From [`Offer::absolute_expiry`] or [`Refund::absolute_expiry`].
	///
	/// [`Offer::absolute_expiry`]: crate::offers::offer::Offer::absolute_expiry
	pub fn absolute_expiry(&self) -> Option<std::time::Duration> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.absolute_expiry();
		ret.map(|inner_ret| inner_ret)
	}
	/// The issuer of the offer or refund.
	///
	/// From [`Offer::issuer`] or [`Refund::issuer`].
	///
	/// [`Offer::issuer`]: crate::offers::offer::Offer::issuer
	pub fn issuer(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// Paths to the recipient originating from publicly reachable nodes.
	///
	/// From [`Offer::paths`] or [`Refund::paths`].
	///
	/// [`Offer::paths`]: crate::offers::offer::Offer::paths
	///
	/// The returned value is a copy: changing it does not change this Bolt12Invoice.
	pub fn message_paths(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.message_paths();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The quantity of items supported.
	///
	/// From [`Offer::supported_quantity`]; `None` if the invoice was created in response to a
	/// [`Refund`].
	///
	/// [`Offer::supported_quantity`]: crate::offers::offer::Offer::supported_quantity
	pub fn supported_quantity(&self) -> Option<crate::lightning::offers::offer::Quantity> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.supported_quantity();
		ret.map(|inner_ret| crate::lightning::offers::offer::Quantity::from_native(&inner_ret))
	}
	/// The public key used by the recipient to sign invoices.
	///
	/// From [`Offer::issuer_signing_pubkey`] and may be `None`; also `None` if the invoice was
	/// created in response to a [`Refund`].
	///
	/// [`Offer::issuer_signing_pubkey`]: crate::offers::offer::Offer::issuer_signing_pubkey
	pub fn issuer_signing_pubkey(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.issuer_signing_pubkey();
		ret.map(|inner_ret| inner_ret)
	}
	/// An unpredictable series of bytes from the payer.
	///
	/// From [`InvoiceRequest::payer_metadata`] or [`Refund::payer_metadata`].
	pub fn payer_metadata(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_metadata();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Features pertaining to requesting an invoice.
	///
	/// From [`InvoiceRequest::invoice_request_features`] or [`Refund::features`].
	///
	/// The returned value is a copy: changing it does not change this Bolt12Invoice.
	pub fn invoice_request_features(&self) -> std::sync::Arc<crate::lightning_types::features::InvoiceRequestFeatures> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.invoice_request_features();
		std::sync::Arc::new(crate::lightning_types::features::InvoiceRequestFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The quantity of items requested or refunded for.
	///
	/// From [`InvoiceRequest::quantity`] or [`Refund::quantity`].
	pub fn quantity(&self) -> Option<u64> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.quantity();
		ret.map(|inner_ret| inner_ret)
	}
	/// A possibly transient pubkey used to sign the invoice request or to send an invoice for a
	/// refund in case there are no [`message_paths`].
	///
	/// [`message_paths`]: Self::message_paths
	pub fn payer_signing_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_signing_pubkey();
		ret
	}
	/// A payer-provided note reflected back in the invoice.
	///
	/// From [`InvoiceRequest::payer_note`] or [`Refund::payer_note`].
	pub fn payer_note(&self) -> Option<String> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payer_note();
		ret.map(|inner_ret| format!("{}", inner_ret))
	}
	/// SHA256 hash of the payment preimage that will be given in return for paying the invoice.
	pub fn payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.payment_hash();
		ret
	}
	/// The minimum amount required for a successful payment of the invoice.
	pub fn amount_msats(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.amount_msats();
		ret
	}
	/// Signature of the invoice verified using [`Bolt12Invoice::signing_pubkey`].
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
	/// Hash that was used for signing the invoice.
	pub fn signable_hash(&self) -> crate::custom_types::Bytes32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.signable_hash();
		crate::custom_types::Bytes32(ret)
	}
	/// Returns the [`OfferId`] if this invoice corresponds to an [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn offer_id(&self) -> Option<std::sync::Arc<crate::lightning::offers::offer::OfferId>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.offer_id();
		ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: std::sync::RwLock::new(inner_ret) }))
	}
	/// Verifies that the invoice was for a request or refund created using the given key by
	/// checking the payer metadata from the invoice request.
	///
	/// Returns the associated [`PaymentId`] to use when sending the payment.
	pub fn verify_using_metadata(&self, key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<lightning::ln::channelmanager::PaymentId, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.verify_using_metadata(&*key.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Re-derives the payer's signing keypair for payer proof creation.
	///
	/// For an invoice requested with [`Offer::request_invoice`], this performs the same key
	/// derivation that occurs when the originating offer was created with
	/// [`OfferBuilder::deriving_signing_pubkey`], allowing the payer to recover their signing
	/// keypair. Likewise, for the refund flow, this performs the same key derivation used by
	/// [`RefundBuilder::deriving_signing_pubkey`].
	///
	/// The keypair is derived from the invoice's own payer metadata (which embeds the payer
	/// [`Nonce`]), so no externally-held nonce or payment id is required. In the common
	/// proof-of-payment flow, callers can use [`PaidBolt12Invoice::prove_payer_derived`].
	///
	/// [`Offer::request_invoice`]: crate::offers::offer::Offer::request_invoice
	/// [`OfferBuilder::deriving_signing_pubkey`]: crate::offers::offer::OfferBuilder::deriving_signing_pubkey
	/// [`RefundBuilder::deriving_signing_pubkey`]: crate::offers::refund::RefundBuilder::deriving_signing_pubkey
	/// [`PaidBolt12Invoice::prove_payer_derived`]: crate::offers::payer_proof::PaidBolt12Invoice::prove_payer_derived
	/// [`Nonce`]: crate::offers::nonce::Nonce
	pub fn derive_payer_signing_keys(&self, key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<bitcoin::secp256k1::Keypair, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.derive_payer_signing_keys(&*key.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns the [`TaggedHash`] of the invoice that was signed.
	///
	/// The returned value is a copy: changing it does not change this Bolt12Invoice.
	pub fn tagged_hash(&self) -> std::sync::Arc<crate::lightning::offers::merkle::TaggedHash> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tagged_hash();
		std::sync::Arc::new(crate::lightning::offers::merkle::TaggedHash { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Tries to convert a Bytes into a Bolt12Invoice (the native type's `TryFrom<Vec<u8>>` implementation)
	#[uniffi::constructor]
	pub fn try_from_bytes(value: Vec<u8>) -> Result<Self, std::sync::Arc<crate::lightning::offers::parse::Bolt12ParseError>> {
		match <lightning::offers::invoice::Bolt12Invoice as core::convert::TryFrom<Vec<u8>>>::try_from(value) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(std::sync::Arc::new(crate::lightning::offers::parse::Bolt12ParseError { inner: std::sync::RwLock::new(e) })),
		}
	}
}

/// Tag for the hash function used when signing a [`Bolt12Invoice`]'s merkle root.
///
/// (The native constant `lightning::offers::invoice::SIGNATURE_TAG`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn invoice_signature_tag() -> String {
	let mut ret = lightning::offers::invoice::SIGNATURE_TAG;
	ret.to_owned()
}
