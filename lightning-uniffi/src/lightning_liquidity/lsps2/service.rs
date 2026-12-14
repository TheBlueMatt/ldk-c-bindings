// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-52 / LSPS2 server-side object, [`LSPS2ServiceHandler`].

/// Server-side configuration options for JIT channels.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct LSPS2ServiceConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::service::LSPS2ServiceConfig>,
}
impl core::fmt::Debug for LSPS2ServiceConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl LSPS2ServiceConfig {
	/// Constructs a new LSPS2ServiceConfig given each field
	#[uniffi::constructor]
	pub fn new(promise_secret_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::service::LSPS2ServiceConfig {
			promise_secret: promise_secret_arg.0,
		}) }
	}
	/// Used to calculate the promise for channel parameters supplied to clients.
	///
	/// Note: If this changes then old promises given out will be considered invalid.
	pub fn get_promise_secret(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).promise_secret;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// Used to calculate the promise for channel parameters supplied to clients.
	///
	/// Note: If this changes then old promises given out will be considered invalid.
	pub fn set_promise_secret(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().promise_secret = val.0;
	}
	/// Creates a copy of this LSPS2ServiceConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A synchroneous wrapper around [`LSPS2ServiceHandler`] to be used in contexts where async is not
/// available.
///
/// This is a view of the LiquidityManagerSync whose method returned it, as that object was at the time:
/// later changes to the LiquidityManagerSync do not show through it. It keeps that value alive until it is
/// destroyed or `free`d, after which calling it panics.
#[derive(uniffi::Object)]
pub struct LSPS2ServiceHandlerSync {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, LSPS2ServiceHandlerSyncLifetime>>>,
}
/// Names the native LSPS2ServiceHandlerSync at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct LSPS2ServiceHandlerSyncLifetime;
impl crate::GuardLifetime for LSPS2ServiceHandlerSyncLifetime {
	type Guard<'a> = lightning_liquidity::lsps2::service::LSPS2ServiceHandlerSync<'a, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning_liquidity::lsps2::service::LSPS2ServiceHandlerSync<'static, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>) -> &'s lightning_liquidity::lsps2::service::LSPS2ServiceHandlerSync<'a, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter> { guard }
}
#[uniffi::export]
impl LSPS2ServiceHandlerSync {
	/// Returns a reference to the used config.
	///
	/// Wraps [`LSPS2ServiceHandler::config`].
	///
	/// The returned value is a copy: changing it does not change this LSPS2ServiceHandlerSync.
	pub fn config(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.config();
		std::sync::Arc::new(crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Used by LSP to inform a client requesting a JIT Channel the token they used is invalid.
	///
	/// Wraps [`LSPS2ServiceHandler::invalid_token_provided`].
	pub fn invalid_token_provided(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.invalid_token_provided(&counterparty_node_id, { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Used by LSP to provide fee parameters to a client requesting a JIT Channel.
	///
	/// Wraps [`LSPS2ServiceHandler::opening_fee_params_generated`].
	pub fn opening_fee_params_generated(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, opening_fee_params_menu: Vec<std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2RawOpeningFeeParams>>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.opening_fee_params_generated(&counterparty_node_id, { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, opening_fee_params_menu.into_iter().map(|inner_arg| { let obj_lock = inner_arg.inner.read().unwrap(); lightning_liquidity::lsps2::msgs::LSPS2RawOpeningFeeParams { min_fee_msat: Clone::clone(&obj_lock.min_fee_msat), proportional: Clone::clone(&obj_lock.proportional), valid_until: Clone::clone(&obj_lock.valid_until), min_lifetime: Clone::clone(&obj_lock.min_lifetime), max_client_to_self_delay: Clone::clone(&obj_lock.max_client_to_self_delay), min_payment_size_msat: Clone::clone(&obj_lock.min_payment_size_msat), max_payment_size_msat: Clone::clone(&obj_lock.max_payment_size_msat), } }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Used by LSP to provide the client with the intercept scid, a unique `user_channel_id`, and
	/// `cltv_expiry_delta` to include in their invoice.
	///
	/// Wraps [`LSPS2ServiceHandler::invoice_parameters_generated`].
	pub fn invoice_parameters_generated(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, intercept_scid: u64, cltv_expiry_delta: u32, client_trusts_lsp: bool, user_channel_id: u128) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.invoice_parameters_generated(&counterparty_node_id, { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, intercept_scid, cltv_expiry_delta, client_trusts_lsp, user_channel_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Forward [`Event::HTLCIntercepted`] event parameters into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::htlc_intercepted`].
	///
	/// [`Event::HTLCIntercepted`]: lightning::events::Event::HTLCIntercepted
	pub fn htlc_intercepted(&self, intercept_scid: u64, intercept_id: lightning::ln::channelmanager::InterceptId, expected_outbound_amount_msat: u64, payment_hash: lightning_types::payment::PaymentHash, inbound_amount_msat: u64) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.htlc_intercepted(intercept_scid, intercept_id, expected_outbound_amount_msat, payment_hash, inbound_amount_msat);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Forward [`Event::HTLCHandlingFailed`] event parameter into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::htlc_handling_failed`].
	///
	/// [`Event::HTLCHandlingFailed`]: lightning::events::Event::HTLCHandlingFailed
	pub fn htlc_handling_failed(&self, failure_type: crate::lightning::events::HTLCHandlingFailureType) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.htlc_handling_failed(failure_type.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Forward [`Event::PaymentForwarded`] event parameter into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::payment_forwarded`].
	///
	/// [`Event::PaymentForwarded`]: lightning::events::Event::PaymentForwarded
	pub fn payment_forwarded(&self, next_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, skimmed_fee_msat: u64, prev_htlcs: Vec<std::sync::Arc<crate::lightning::events::InboundHTLCLocator>>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.payment_forwarded({ let inner_lock = next_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, skimmed_fee_msat, &prev_htlcs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>()[..]);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Forward [`Event::ChannelClosed`] event parameter into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_closed`].
	///
	/// [`Event::ChannelClosed`]: lightning::events::Event::ChannelClosed
	pub fn channel_closed(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.channel_closed({ let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Wraps [`LSPS2ServiceHandler::channel_needs_manual_broadcast`].
	pub fn channel_needs_manual_broadcast(&self, user_channel_id: u128, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> Result<bool, crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.channel_needs_manual_broadcast(user_channel_id, &counterparty_node_id);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Wraps [`LSPS2ServiceHandler::store_funding_transaction`].
	pub fn store_funding_transaction(&self, user_channel_id: u128, counterparty_node_id: bitcoin::secp256k1::PublicKey, funding_tx: bitcoin::transaction::Transaction) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.store_funding_transaction(user_channel_id, &counterparty_node_id, funding_tx);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Wraps [`LSPS2ServiceHandler::set_funding_tx_broadcast_safe`].
	pub fn set_funding_tx_broadcast_safe(&self, user_channel_id: u128, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.set_funding_tx_broadcast_safe(user_channel_id, &counterparty_node_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Abandons a pending JIT‐open flow for `user_channel_id`, removing all local state.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_open_abandoned`].
	pub fn channel_open_abandoned(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, user_channel_id: u128) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.channel_open_abandoned(&counterparty_node_id, user_channel_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Used to fail intercepted HTLCs backwards when a channel open attempt ultimately fails.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_open_failed`].
	pub fn channel_open_failed(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, user_channel_id: u128) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.channel_open_failed(&counterparty_node_id, user_channel_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Forward [`Event::ChannelReady`] event parameters into this function.
	///
	/// Wraps [`LSPS2ServiceHandler::channel_ready`].
	///
	/// [`Event::ChannelReady`]: lightning::events::Event::ChannelReady
	pub fn channel_ready(&self, user_channel_id: u128, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ServiceHandlerSync was freed and can no longer be used").get();
		let mut ret = this_guard.channel_ready(user_channel_id, &*channel_id.inner.read().unwrap(), &counterparty_node_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Releases the native LSPS2ServiceHandlerSync and this view's share of the LiquidityManagerSync it borrows from,
	/// without waiting for this object to be destroyed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap().take();
		drop(freed);
	}
}
