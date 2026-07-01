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
	pub(crate) inner: lightning::routing::utxo::UtxoResult,
}

/// Represents a future resolution of a [`UtxoLookup::get_utxo`] query resolving async.
///
/// See [`UtxoResult::Async`] and [`UtxoFuture::resolve`] for more info.
#[derive(uniffi::Object)]
pub struct UtxoFuture {
	/// The underlying native Rust object
	pub(crate) inner: lightning::routing::utxo::UtxoFuture,
}
#[uniffi::export]
impl UtxoFuture {
	/// Builds a new future for later resolution.
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = lightning::routing::utxo::UtxoFuture::new();
		Self { inner: ret }
	}
}
