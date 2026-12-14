// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module provides synchronous wrappers around [`BumpTransactionEventHandler`] and related types.

/// A handler for [`Event::BumpTransaction`] events that sources confirmed UTXOs from a
/// [`CoinSelectionSourceSync`] to fee bump transactions via Child-Pays-For-Parent (CPFP) or
/// Replace-By-Fee (RBF).
///
/// For an asynchronous version of this handler, see [`BumpTransactionEventHandler`].
///
/// [`Event::BumpTransaction`]: crate::events::Event::BumpTransaction
///
/// A BumpTransactionEventHandlerSync keeps the trait implementations it is given alive for as long
/// as it holds them. An implementation given to a BumpTransactionEventHandlerSync must not, in
/// turn, keep that BumpTransactionEventHandlerSync alive - directly or through other objects:
/// neither would ever be freed. An implementation which needs the BumpTransactionEventHandlerSync
/// holds a weak reference (of its language) to the very object the application keeps, or releases
/// its reference at shutdown. See "Object lifetimes and reference cycles" in the documentation of
/// these bindings.
#[derive(uniffi::Object)]
pub struct BumpTransactionEventHandlerSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync<crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync, crate::lightning::sign::AnySignerProvider, crate::lightning::util::logger::AnyLogger>>,
}
#[uniffi::export]
impl BumpTransactionEventHandlerSync {
	/// Constructs a new instance of [`BumpTransactionEventHandlerSync`].
	///
	/// The returned BumpTransactionEventHandlerSync keeps the implementations passed as `broadcaster`,
	/// `utxo_source`, `signer_provider` and `logger` alive for as long as it holds them.
	#[uniffi::constructor]
	pub fn new(broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, utxo_source: std::sync::Arc<crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync>, signer_provider: std::sync::Arc<crate::lightning::sign::AnySignerProvider>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Self {
		let mut ret = <lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync<crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync, crate::lightning::sign::AnySignerProvider, crate::lightning::util::logger::AnyLogger>>::new(Clone::clone(&*broadcaster), Clone::clone(&*utxo_source), Clone::clone(&*signer_provider), Clone::clone(&*logger));
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Handles all variants of [`BumpTransactionEvent`].
	pub fn handle_event(&self, event: crate::lightning::events::bump_transaction::BumpTransactionEvent) {
		let mut ret = self.inner.handle_event(&(event.into_native()));
		ret
	}
}
