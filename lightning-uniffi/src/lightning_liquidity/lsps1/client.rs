// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-51 / LSPS1 client object, [`LSPS1ClientHandler`].

/// Client-side configuration options for bLIP-51 / LSPS1 channel requests.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct LSPS1ClientConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::client::LSPS1ClientConfig>,
}
impl core::fmt::Debug for LSPS1ClientConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl LSPS1ClientConfig {
	/// Constructs a new LSPS1ClientConfig given each field
	#[uniffi::constructor]
	pub fn new(max_channel_fees_msat_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::client::LSPS1ClientConfig {
			max_channel_fees_msat: max_channel_fees_msat_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// The maximally allowed channel fees.
	pub fn get_max_channel_fees_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_channel_fees_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The maximally allowed channel fees.
	pub fn set_max_channel_fees_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().max_channel_fees_msat = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this LSPS1ClientConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The main object allowing to send and receive bLIP-51 / LSPS1 messages.
///
/// This is a view of the LiquidityManagerSync whose method returned it, as that object was at the time:
/// later changes to the LiquidityManagerSync do not show through it. It keeps that value alive until it is
/// destroyed or `free`d, after which calling it panics.
#[derive(uniffi::Object)]
pub struct LSPS1ClientHandler {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, LSPS1ClientHandlerLifetime>>>,
}
/// Names the native LSPS1ClientHandler at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct LSPS1ClientHandlerLifetime;
impl crate::GuardLifetime for LSPS1ClientHandlerLifetime {
	type Guard<'a> = &'a lightning_liquidity::lsps1::client::LSPS1ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s &'static lightning_liquidity::lsps1::client::LSPS1ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>>) -> &'s &'a lightning_liquidity::lsps1::client::LSPS1ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>> { guard }
}
#[uniffi::export]
impl LSPS1ClientHandler {
	/// Returns a reference to the used config.
	///
	/// The returned value is a copy: changing it does not change this LSPS1ClientHandler.
	pub fn config(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.config();
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Request the supported options from the LSP.
	///
	/// The user will receive the LSP's response via an [`SupportedOptionsReady`] event.
	///
	/// `counterparty_node_id` is the `node_id` of the LSP you would like to use.
	///
	/// Returns the used [`LSPSRequestId`], which will be returned via [`SupportedOptionsReady`].
	///
	/// [`SupportedOptionsReady`]: crate::lsps1::event::LSPS1ClientEvent::SupportedOptionsReady
	pub fn request_supported_options(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.request_supported_options(counterparty_node_id);
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(ret) })
	}
	/// Places an order with the connected LSP given its `counterparty_node_id`.
	///
	/// The client agrees to paying channel fees according to the provided parameters.
	pub fn create_order(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, order: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>, refund_onchain_address: Option<bitcoin::Address>) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.create_order(&counterparty_node_id, { let inner_lock = order.inner.read().unwrap(); Clone::clone(&*inner_lock) }, refund_onchain_address.map(|inner_arg| inner_arg));
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(ret) })
	}
	/// Queries the status of a pending payment, i.e., whether a payment has been received by the LSP.
	///
	/// Upon success an [`LSPS1ClientEvent::OrderStatus`] event will be emitted.
	///
	/// [`LSPS1ClientEvent::OrderStatus`]: crate::lsps1::event::LSPS1ClientEvent::OrderStatus
	pub fn check_order_status(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, order_id: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.check_order_status(&counterparty_node_id, { let inner_lock = order_id.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(ret) })
	}
	/// Releases the native LSPS1ClientHandler and this view's share of the LiquidityManagerSync it borrows from,
	/// without waiting for this object to be destroyed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap().take();
		drop(freed);
	}
}
