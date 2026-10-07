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
#[derive(uniffi::Object)]
pub struct BumpTransactionEventHandlerSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::util::wallet_utils::CoinSelectionSourceSyncAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::util::logger::LoggerAdapter>>,
}
#[uniffi::export]
impl BumpTransactionEventHandlerSync {
	/// Constructs a new instance of [`BumpTransactionEventHandlerSync`].
	#[uniffi::constructor]
	pub fn new(broadcaster: std::sync::Arc<dyn crate::lightning::chain::chaininterface::BroadcasterInterface>, utxo_source: std::sync::Arc<dyn crate::lightning::util::wallet_utils::CoinSelectionSourceSync>, signer_provider: std::sync::Arc<dyn crate::lightning::sign::SignerProvider>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::util::wallet_utils::CoinSelectionSourceSyncAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::util::logger::LoggerAdapter>>::new(crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter { inner: broadcaster }, crate::lightning::util::wallet_utils::CoinSelectionSourceSyncAdapter { inner: utxo_source }, crate::lightning::sign::SignerProviderAdapter { inner: signer_provider }, crate::lightning::util::logger::LoggerAdapter { inner: logger });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Handles all variants of [`BumpTransactionEvent`].
	pub fn handle_event(&self, event: crate::lightning::events::bump_transaction::BumpTransactionEvent) {
		let mut ret = self.inner.handle_event(&(event.into_native()));
		ret
	}
}
