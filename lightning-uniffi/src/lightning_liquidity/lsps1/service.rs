// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-51 / LSPS1 server object, [`LSPS1ServiceHandler`].

/// Server-side configuration options for bLIP-51 / LSPS1 channel requests.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct LSPS1ServiceConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps1::service::LSPS1ServiceConfig>,
}
impl core::fmt::Debug for LSPS1ServiceConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl LSPS1ServiceConfig {
	/// Constructs a new LSPS1ServiceConfig given each field
	#[uniffi::constructor]
	pub fn new(supported_options_arg: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Options>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps1::service::LSPS1ServiceConfig {
			supported_options: { let inner_lock = supported_options_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// The options supported by the LSP.
	///
	/// The returned value is a copy: changing it does not change this LSPS1ServiceConfig. To change this
	/// LSPS1ServiceConfig, pass the changed value to `set_supported_options`.
	pub fn get_supported_options(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Options> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).supported_options;
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1Options { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The options supported by the LSP.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LSPS1ServiceConfig.
	pub fn set_supported_options(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Options>) {
		self.inner.write().unwrap().supported_options = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this LSPS1ServiceConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A synchroneous wrapper around [`LSPS1ServiceHandler`] to be used in contexts where async is not
/// available.
///
/// This is a view of the LiquidityManagerSync whose method returned it, as that object was at the time:
/// later changes to the LiquidityManagerSync do not show through it. It keeps that value alive until it is
/// destroyed or `free`d, after which calling it panics.
#[derive(uniffi::Object)]
pub struct LSPS1ServiceHandlerSync {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, LSPS1ServiceHandlerSyncLifetime>>>,
}
/// Names the native LSPS1ServiceHandlerSync at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct LSPS1ServiceHandlerSyncLifetime;
impl crate::GuardLifetime for LSPS1ServiceHandlerSyncLifetime {
	type Guard<'a> = lightning_liquidity::lsps1::service::LSPS1ServiceHandlerSync<'a, crate::lightning::sign::EntropySourceAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>, crate::lightning_liquidity::utils::time::TimeProviderAdapter>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning_liquidity::lsps1::service::LSPS1ServiceHandlerSync<'static, crate::lightning::sign::EntropySourceAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>, crate::lightning_liquidity::utils::time::TimeProviderAdapter>) -> &'s lightning_liquidity::lsps1::service::LSPS1ServiceHandlerSync<'a, crate::lightning::sign::EntropySourceAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>, crate::lightning_liquidity::utils::time::TimeProviderAdapter> { guard }
}
#[uniffi::export]
impl LSPS1ServiceHandlerSync {
	/// Returns a reference to the used config.
	///
	/// Wraps [`LSPS1ServiceHandler::config`].
	///
	/// The returned value is a copy: changing it does not change this LSPS1ServiceHandlerSync.
	pub fn config(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.config();
		std::sync::Arc::new(crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Used by LSP to send response containing details regarding the channel fees and payment information.
	///
	/// Wraps [`LSPS1ServiceHandler::send_payment_details`].
	pub fn send_payment_details(&self, request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, payment_details: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.send_payment_details({ let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, counterparty_node_id, { let inner_lock = payment_details.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Used by LSP to inform a client that an order was rejected because the used token was invalid.
	///
	/// Wraps [`LSPS1ServiceHandler::invalid_token_provided`].
	pub fn invalid_token_provided(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.invalid_token_provided(counterparty_node_id, { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Used by LSP to inform a client that an order was rejected because they require onchain
	/// payments and the client didn't provide a `refund_onchain_address`.
	///
	/// Wraps [`LSPS1ServiceHandler::onchain_payments_required`].
	pub fn onchain_payments_required(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.onchain_payments_required(counterparty_node_id, { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Marks an order as paid after payment has been received.
	///
	/// Wraps [`LSPS1ServiceHandler::order_payment_received`].
	pub fn order_payment_received(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, order_id: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>, method: crate::lightning_liquidity::lsps1::service::PaymentMethod) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.order_payment_received(counterparty_node_id, { let inner_lock = order_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, method.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Marks an order as completed after the channel has been opened.
	///
	/// Wraps [`LSPS1ServiceHandler::order_channel_opened`].
	pub fn order_channel_opened(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, order_id: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>, channel_info: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.order_channel_opened(counterparty_node_id, { let inner_lock = order_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = channel_info.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Marks an order as failed and refunded.
	///
	/// Wraps [`LSPS1ServiceHandler::order_failed_and_refunded`].
	pub fn order_failed_and_refunded(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, order_id: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS1ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.order_failed_and_refunded(counterparty_node_id, { let inner_lock = order_id.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Releases the native LSPS1ServiceHandlerSync and this view's share of the LiquidityManagerSync it borrows from,
	/// without waiting for this object to be destroyed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap().take();
		drop(freed);
	}
}

/// Indicates which payment method was used for the order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PaymentMethod {
	/// A Lightning payment using BOLT 11.
	Bolt11,
	/// A Lightning payment using BOLT 12.
	Bolt12,
	/// An onchain payment.
	Onchain,
}
impl PaymentMethod {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::service::PaymentMethod) -> Self {
		match native {
			lightning_liquidity::lsps1::service::PaymentMethod::Bolt11 => PaymentMethod::Bolt11,
			lightning_liquidity::lsps1::service::PaymentMethod::Bolt12 => PaymentMethod::Bolt12,
			lightning_liquidity::lsps1::service::PaymentMethod::Onchain => PaymentMethod::Onchain,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PaymentMethod are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_liquidity::lsps1::service::PaymentMethod {
		match self {
			PaymentMethod::Bolt11 => lightning_liquidity::lsps1::service::PaymentMethod::Bolt11,
			PaymentMethod::Bolt12 => lightning_liquidity::lsps1::service::PaymentMethod::Bolt12,
			PaymentMethod::Onchain => lightning_liquidity::lsps1::service::PaymentMethod::Onchain,
		}
	}
}
