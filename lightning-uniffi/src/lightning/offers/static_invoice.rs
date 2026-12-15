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

/// Builds a [`StaticInvoice`] from an [`Offer`].
///
/// [`Offer`]: crate::offers::offer::Offer
///
/// This is a view of the OffersMessageFlow whose method returned it, as that object was at the time:
/// later changes to the OffersMessageFlow do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
/// (One built by a constructor of its own borrows from no other object.)
/// It may also borrow from what that method was passed (Offer), which it
/// keeps alive - as that was at the time - in the same way.
#[derive(uniffi::Object)]
pub struct StaticInvoiceBuilder {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<StaticInvoiceBuilderLifetime>>>,
}
/// Names the native StaticInvoiceBuilder at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct StaticInvoiceBuilderLifetime;
impl crate::GuardLifetime for StaticInvoiceBuilderLifetime {
	type Guard<'a> = lightning::offers::static_invoice::StaticInvoiceBuilder<'a>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::offers::static_invoice::StaticInvoiceBuilder<'static>) -> &'s lightning::offers::static_invoice::StaticInvoiceBuilder<'a> { guard }
}
#[uniffi::export]
impl StaticInvoiceBuilder {
	/// Initialize a [`StaticInvoiceBuilder`] from the given [`Offer`].
	///
	/// The invoice's expiration will default to [`DEFAULT_RELATIVE_EXPIRY`] after `created_at` unless
	/// overridden by [`StaticInvoiceBuilder::relative_expiry`].
	///
	/// The returned StaticInvoiceBuilder borrows from `offer` as passed: it keeps that alive, and later
	/// changes to it do not show through.
	#[uniffi::constructor]
	pub fn for_offer_using_derived_keys(offer: std::sync::Arc<crate::lightning::offers::offer::Offer>, payment_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPaymentPath>>, held_htlc_available_paths: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, created_at: std::time::Duration, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>) -> Result<Self, crate::lightning::offers::parse::Bolt12SemanticError> {
		let view_owner_0 = std::sync::Arc::clone(&*offer.inner.read().unwrap());
		let view_owner = std::sync::Arc::new((view_owner_0, ));
		let view_res = crate::OwnedGuard::<crate::lightning::offers::static_invoice::StaticInvoiceBuilderLifetime>::try_new(view_owner, |view_owners: &(std::sync::Arc<lightning::offers::offer::Offer>, )| {
			let mut ret = <lightning::offers::static_invoice::StaticInvoiceBuilder>::for_offer_using_derived_keys(&*view_owners.0, payment_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), held_htlc_available_paths.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), created_at, &*expanded_key.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &bitcoin::secp256k1::global::SECP256K1);
			ret.map(|view_val| (view_val, ()))
		});
		match view_res {
			Ok((view_guard, ())) => Ok(Self { inner: std::sync::RwLock::new(Some(view_guard)) }),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Builds an [`UnsignedStaticInvoice`] after checking for valid semantics, returning it along with
	/// the [`Keypair`] needed to sign it.
	pub fn build(&self) -> Result<crate::tuples::TupleUnsignedStaticInvoiceKeypair, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("StaticInvoiceBuilder was freed and can no longer be used").get();
		let mut this = Clone::clone(this_guard);
		let mut ret = this.build();
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleUnsignedStaticInvoiceKeypair { a: std::sync::Arc::new(crate::lightning::offers::static_invoice::UnsignedStaticInvoice { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, } }),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	/// Builds a signed [`StaticInvoice`] after checking for valid semantics.
	pub fn build_and_sign(&self) -> Result<std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, crate::lightning::offers::parse::Bolt12SemanticError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("StaticInvoiceBuilder was freed and can no longer be used").get();
		let mut this = Clone::clone(this_guard);
		let mut ret = this.build_and_sign(&bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::static_invoice::StaticInvoice { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::offers::parse::Bolt12SemanticError::from_native(&e)),
		}
	}
	///Sets the [`StaticInvoice::relative_expiry`]
	///as seconds since [`StaticInvoice::created_at`].
	///Any expiry that has already passed is valid and can be checked for using
	///[`StaticInvoice::is_expired`].
	///
	/// Successive calls to this method will override the previous setting.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn relative_expiry(self: std::sync::Arc<Self>, relative_expiry_secs: u32) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("StaticInvoiceBuilder was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).relative_expiry(relative_expiry_secs);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2WSH address to [`StaticInvoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2WSH addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v0_p2wsh(self: std::sync::Arc<Self>, script_hash: bitcoin::WScriptHash) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("StaticInvoiceBuilder was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v0_p2wsh(&script_hash);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2WPKH address to [`StaticInvoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2WPKH addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v0_p2wpkh(self: std::sync::Arc<Self>, pubkey_hash: bitcoin::WPubkeyHash) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("StaticInvoiceBuilder was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v0_p2wpkh(&pubkey_hash);
				*this_guard = ret;
			});
		}
		self
	}
	///Adds a P2TR address to [`StaticInvoice::fallbacks`].
	///
	/// Successive calls to this method will add another address. Caller is responsible for not
	/// adding duplicate addresses and only calling if capable of receiving to P2TR addresses.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn fallback_v1_p2tr_tweaked(self: std::sync::Arc<Self>, output_key: bitcoin::key::TweakedPublicKey) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("StaticInvoiceBuilder was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).fallback_v1_p2tr_tweaked(&output_key);
				*this_guard = ret;
			});
		}
		self
	}
	///Sets [`StaticInvoice::invoice_features`]
	///to indicate MPP may be used. Otherwise, MPP is disallowed.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn allow_mpp(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("StaticInvoiceBuilder was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).allow_mpp();
				*this_guard = ret;
			});
		}
		self
	}
	///Sets [`StaticInvoice::invoice_features`]
	///to indicate MPP must not be used.
	///
	/// This only controls what the invoice advertises. It does not enforce single-HTLC receipt.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn disallow_mpp(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		{
			let mut this_lock = self.inner.write().unwrap();
			if this_lock.is_none() { drop(this_lock); panic!("StaticInvoiceBuilder was freed and can no longer be used"); }
			let this_res = this_lock.as_mut().unwrap().with_mut(|this_guard| {
				let mut ret = Clone::clone(&*this_guard).disallow_mpp();
				*this_guard = ret;
			});
		}
		self
	}
	/// Releases the native StaticInvoiceBuilder and this view's share of the OffersMessageFlow it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
	/// Creates a copy of this StaticInvoiceBuilder: a new, independent object holding a clone of the native
	/// value, which borrows from (and keeps alive) what this one borrows from. Later changes to
	/// either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let this_lock = self.inner.read().unwrap();
		let native_copy = this_lock.as_ref().expect("StaticInvoiceBuilder was freed and can no longer be used").derive(|this_guard, _| Clone::clone(this_guard));
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(Some(native_copy)) })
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
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnySignStaticInvoiceFn`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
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
///
/// An `AnySignStaticInvoiceFn` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the
/// `AnySignStaticInvoiceFn` itself right after passing it on. An implementation must not store an
/// `AnySignStaticInvoiceFn` of itself, nor anything else which holds it - directly or through other
/// objects: neither would ever be freed. Make the `AnySignStaticInvoiceFn` where it is passed
/// instead. An implementation which needs an object it was given to holds a weak reference (of its
/// language) to the very object the application keeps, or releases its reference at shutdown. See
/// "Object lifetimes and reference cycles" in the documentation of these bindings.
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
	///
	/// The returned `AnySignStaticInvoiceFn` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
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

/// Static invoices default to expiring after 2 weeks.
///
/// (The native constant `lightning::offers::static_invoice::DEFAULT_RELATIVE_EXPIRY`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn default_relative_expiry() -> std::time::Duration {
	let mut ret = lightning::offers::static_invoice::DEFAULT_RELATIVE_EXPIRY;
	ret
}

/// Tag for the hash function used when signing a [`StaticInvoice`]'s merkle root.
///
/// (The native constant `lightning::offers::static_invoice::SIGNATURE_TAG`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn static_invoice_signature_tag() -> String {
	let mut ret = lightning::offers::static_invoice::SIGNATURE_TAG;
	ret.to_owned()
}
