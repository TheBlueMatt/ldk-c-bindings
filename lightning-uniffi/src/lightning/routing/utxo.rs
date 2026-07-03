// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module contains traits for LDK to access UTXOs to check gossip data is correct.
//!
//! When lightning nodes gossip channel information, they resist DoS attacks by checking that each
//! channel matches a UTXO on-chain, requiring at least some marginal on-chain transacting in
//! order to announce a channel. This module handles that checking.

/// An error when accessing the chain via [`UtxoLookup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UtxoLookupError {
	/// The requested chain is unknown.
	UnknownChain,
	/// The requested transaction doesn't exist or hasn't confirmed.
	UnknownTx,
}
impl UtxoLookupError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::utxo::UtxoLookupError) -> Self {
		match native {
			lightning::routing::utxo::UtxoLookupError::UnknownChain => UtxoLookupError::UnknownChain,
			lightning::routing::utxo::UtxoLookupError::UnknownTx => UtxoLookupError::UnknownTx,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of UtxoLookupError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::routing::utxo::UtxoLookupError {
		match self {
			UtxoLookupError::UnknownChain => lightning::routing::utxo::UtxoLookupError::UnknownChain,
			UtxoLookupError::UnknownTx => lightning::routing::utxo::UtxoLookupError::UnknownTx,
		}
	}
}

/// The result of a [`UtxoLookup::get_utxo`] call. A call may resolve either synchronously,
/// returning the `Sync` variant, or asynchronously, returning an [`UtxoFuture`] in the `Async`
/// variant.
#[derive(uniffi::Object)]
pub struct UtxoResult {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::utxo::UtxoResult>,
}
#[uniffi::export]
impl UtxoResult {
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::routing::utxo::UtxoResult::Sync(..) => "Sync".to_owned(),
			lightning::routing::utxo::UtxoResult::Async(..) => "Async".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the a of a Async, or None for other variants
	pub fn async_a(&self) -> Option<std::sync::Arc<crate::lightning::routing::utxo::UtxoFuture>> {
		if let lightning::routing::utxo::UtxoResult::Async(a, ..) = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::routing::utxo::UtxoFuture { inner: std::sync::RwLock::new(Clone::clone(a)) }))
		} else { None }
	}
}

/// The `UtxoLookup` trait defines behavior for accessing on-chain UTXOs.
#[uniffi::export(with_foreign)]
pub trait UtxoLookup: Send + Sync {
	/// Returns the transaction output of a funding transaction encoded by [`short_channel_id`].
	/// Returns an error if `chain_hash` is for a different chain or if such a transaction output is
	/// unknown.
	///
	/// [`short_channel_id`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#definition-of-short_channel_id
	fn get_utxo(&self, chain_hash: bitcoin::constants::ChainHash, short_channel_id: u64) -> std::sync::Arc<crate::lightning::routing::utxo::UtxoResult>;
}

/// A holder for a (possibly foreign-language) implementation of UtxoLookup,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct UtxoLookupAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn UtxoLookup>,
}
impl lightning::routing::utxo::UtxoLookup for UtxoLookupAdapter {
	fn get_utxo(&self, chain_hash: &bitcoin::constants::ChainHash, short_channel_id: u64) -> lightning::routing::utxo::UtxoResult {
		let mut ret = self.inner.get_utxo(Clone::clone(chain_hash), short_channel_id);
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
}

/// Represents a future resolution of a [`UtxoLookup::get_utxo`] query resolving async.
///
/// See [`UtxoResult::Async`] and [`UtxoFuture::resolve`] for more info.
#[derive(uniffi::Object)]
pub struct UtxoFuture {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::utxo::UtxoFuture>,
}
#[uniffi::export]
impl UtxoFuture {
	/// Builds a new future for later resolution.
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = <lightning::routing::utxo::UtxoFuture>::new();
		Self { inner: std::sync::RwLock::new(ret) }
	}
}
