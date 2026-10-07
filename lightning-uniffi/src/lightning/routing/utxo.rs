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
#[derive(Clone, uniffi::Enum)]
pub enum UtxoResult {
	/// A result which was resolved synchronously. It either includes a [`TxOut`] for the output
	/// requested or a [`UtxoLookupError`].
	Sync(crate::tuples::ResultTxOutUtxoLookupError),
	/// A result which will be resolved asynchronously. It includes a [`UtxoFuture`], a `clone` of
	/// which you must keep locally and call [`UtxoFuture::resolve`] on once the lookup completes.
	///
	/// Note that in order to avoid runaway memory usage, the number of parallel checks is limited,
	/// but only fairly loosely. Because a pending checks block all message processing, leaving
	/// checks pending for an extended time may cause DoS of other functions. It is recommended you
	/// keep a tight timeout on lookups, on the order of a few seconds.
	Async(std::sync::Arc<crate::lightning::routing::utxo::UtxoFuture>),
}
impl UtxoResult {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::utxo::UtxoResult) -> Self {
		match native {
			lightning::routing::utxo::UtxoResult::Sync(orig_a, ..) => UtxoResult::Sync(match orig_a { Ok(ok_val) => crate::tuples::ResultTxOutUtxoLookupError::Ok { value: Clone::clone(ok_val) }, Err(err_val) => crate::tuples::ResultTxOutUtxoLookupError::Err { error: crate::lightning::routing::utxo::UtxoLookupError::from_native(err_val) } }),
			lightning::routing::utxo::UtxoResult::Async(orig_a, ..) => UtxoResult::Async(std::sync::Arc::new(crate::lightning::routing::utxo::UtxoFuture { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of UtxoResult are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::routing::utxo::UtxoResult {
		match self {
			UtxoResult::Sync(orig_a) => lightning::routing::utxo::UtxoResult::Sync(match orig_a { crate::tuples::ResultTxOutUtxoLookupError::Ok { value } => Ok(value), crate::tuples::ResultTxOutUtxoLookupError::Err { error } => Err(error.into_native()) }),
			UtxoResult::Async(orig_a) => lightning::routing::utxo::UtxoResult::Async({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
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
	fn get_utxo(&self, chain_hash: bitcoin::constants::ChainHash, short_channel_id: u64) -> crate::lightning::routing::utxo::UtxoResult;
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
		ret.into_native()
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
	/// Resolves this future against the given `graph` and with the given `result`.
	///
	/// This is identical to calling [`UtxoFuture::resolve`] with a dummy `gossip`, disabling
	/// forwarding the validated gossip message onwards to peers.
	///
	/// Because this may cause the [`NetworkGraph`]'s [`processing_queue_high`] to flip, in order
	/// to allow us to interact with peers again, you should call [`PeerManager::process_events`]
	/// after this.
	///
	/// [`processing_queue_high`]: crate::ln::msgs::RoutingMessageHandler::processing_queue_high
	/// [`PeerManager::process_events`]: crate::ln::peer_handler::PeerManager::process_events
	pub fn resolve_without_forwarding(&self, graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, result: crate::tuples::ResultTxOutUtxoLookupError) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.resolve_without_forwarding(&*graph.inner, match result { crate::tuples::ResultTxOutUtxoLookupError::Ok { value } => Ok(value), crate::tuples::ResultTxOutUtxoLookupError::Err { error } => Err(error.into_native()) });
		ret
	}
	/// Resolves this future against the given `graph` and with the given `result`.
	///
	/// The given `gossip` is used to broadcast any validated messages onwards to all peers which
	/// have available buffer space.
	///
	/// Because this may cause the [`NetworkGraph`]'s [`processing_queue_high`] to flip, in order
	/// to allow us to interact with peers again, you should call [`PeerManager::process_events`]
	/// after this.
	///
	/// [`processing_queue_high`]: crate::ln::msgs::RoutingMessageHandler::processing_queue_high
	/// [`PeerManager::process_events`]: crate::ln::peer_handler::PeerManager::process_events
	pub fn resolve(&self, graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, gossip: std::sync::Arc<crate::lightning::routing::gossip::P2PGossipSync>, result: crate::tuples::ResultTxOutUtxoLookupError) {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.resolve(&*graph.inner, std::sync::Arc::clone(&gossip.inner), match result { crate::tuples::ResultTxOutUtxoLookupError::Ok { value } => Ok(value), crate::tuples::ResultTxOutUtxoLookupError::Err { error } => Err(error.into_native()) });
		ret
	}
}
