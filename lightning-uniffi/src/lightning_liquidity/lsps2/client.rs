// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-52 / LSPS2 client object, [`LSPS2ClientHandler`].

/// Client-side configuration options for JIT channels.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct LSPS2ClientConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps2::client::LSPS2ClientConfig>,
}
impl core::fmt::Debug for LSPS2ClientConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl LSPS2ClientConfig {
	/// Constructs a new LSPS2ClientConfig given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps2::client::LSPS2ClientConfig {
		}) }
	}
	/// Constructs a LSPS2ClientConfig with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Creates a copy of this LSPS2ClientConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The main object allowing to send and receive bLIP-52 / LSPS2 messages.
///
/// Note that currently only the 'client-trusts-LSP' trust model is supported, i.e., we don't
/// provide any additional API guidance to allow withholding the preimage until the channel is
/// opened. Please refer to the [`bLIP-52 / LSPS2 specification`] for more information.
///
/// [`bLIP-52 / LSPS2 specification`]: https://github.com/lightning/blips/blob/master/blip-0052.md#trust-models
///
/// This is a view of the LiquidityManagerSync whose method returned it, as that object was at the time:
/// later changes to the LiquidityManagerSync do not show through it. It keeps that value alive until it is
/// destroyed or `free`d, after which calling it panics.
#[derive(uniffi::Object)]
pub struct LSPS2ClientHandler {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, LSPS2ClientHandlerLifetime>>>,
}
/// Names the native LSPS2ClientHandler at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct LSPS2ClientHandlerLifetime;
impl crate::GuardLifetime for LSPS2ClientHandlerLifetime {
	type Guard<'a> = &'a lightning_liquidity::lsps2::client::LSPS2ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s &'static lightning_liquidity::lsps2::client::LSPS2ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>>) -> &'s &'a lightning_liquidity::lsps2::client::LSPS2ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>> { guard }
}
#[uniffi::export]
impl LSPS2ClientHandler {
	/// Returns a reference to the used config.
	///
	/// The returned value is a copy: changing it does not change this LSPS2ClientHandler.
	pub fn config(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.config();
		std::sync::Arc::new(crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Request the channel opening parameters from the LSP.
	///
	/// This initiates the JIT-channel flow that, at the end of it, will have the LSP
	/// open a channel with sufficient inbound liquidity to be able to receive the payment.
	///
	/// The user will receive the LSP's response via an [`OpeningParametersReady`] event.
	///
	/// `counterparty_node_id` is the `node_id` of the LSP you would like to use.
	///
	/// `token` is an optional `String` that will be provided to the LSP.
	/// It can be used by the LSP as an API key, coupon code, or some other way to identify a user.
	///
	/// Returns the used [`LSPSRequestId`], which will be returned via [`OpeningParametersReady`].
	///
	/// [`OpeningParametersReady`]: crate::lsps2::event::LSPS2ClientEvent::OpeningParametersReady
	pub fn request_opening_params(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, token: Option<String>) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.request_opening_params(counterparty_node_id, token.map(|inner_arg| inner_arg));
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(ret) })
	}
	/// Confirms a set of chosen channel opening parameters to use for the JIT channel and
	/// requests the necessary invoice generation parameters from the LSP.
	///
	/// Should be called in response to receiving a [`OpeningParametersReady`] event.
	///
	/// The user will receive the LSP's response via an [`InvoiceParametersReady`] event.
	///
	/// If `payment_size_msat` is [`Option::Some`] then the invoice will be for a fixed amount
	/// and MPP can be used to pay it.
	///
	/// If `payment_size_msat` is [`Option::None`] then the invoice can be for an arbitrary amount
	/// but MPP can no longer be used to pay it.
	///
	/// The client agrees to paying an opening fee equal to
	/// `max(min_fee_msat, proportional * (payment_size_msat / 1_000_000))`.
	///
	/// Returns the used [`LSPSRequestId`] that was used for the buy request.
	///
	/// [`OpeningParametersReady`]: crate::lsps2::event::LSPS2ClientEvent::OpeningParametersReady
	/// [`InvoiceParametersReady`]: crate::lsps2::event::LSPS2ClientEvent::InvoiceParametersReady
	pub fn select_opening_params(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, payment_size_msat: Option<u64>, opening_fee_params: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>) -> Result<std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning::util::errors::APIError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS2ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.select_opening_params(counterparty_node_id, payment_size_msat.map(|inner_arg| inner_arg), { let inner_lock = opening_fee_params.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Releases the native LSPS2ClientHandler and this view's share of the LiquidityManagerSync it borrows from,
	/// without waiting for this object to be destroyed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap().take();
		drop(freed);
	}
}
