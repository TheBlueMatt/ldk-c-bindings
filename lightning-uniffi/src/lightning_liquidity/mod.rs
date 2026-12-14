// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//!lightning_liquidity
//! The goal of this crate is to provide types and primitives to integrate a spec-compliant LSP
//! with an LDK-based node. To this end, this crate provides client-side as well as service-side
//! logic to implement the LSPS specifications.
//!
//! **Note**: Service-side support is currently considered \"beta\", i.e., not fully ready for
//! production use.
//!
//! Currently the following specifications are supported:
//! - [bLIP-50 / LSPS0] defines the transport protocol with the LSP over which the other protocols communicate.
//! - [bLIP-51 / LSPS1] defines a protocol for ordering Lightning channels from an LSP. This is useful when the client needs
//! inbound Lightning liquidity for which they are willing and able to pay in bitcoin.
//! - [bLIP-52 / LSPS2] defines a protocol for generating a special invoice for which, when paid,
//! an LSP will open a \"just-in-time\" channel. This is useful for the initial on-boarding of
//! clients as the channel opening fees are deducted from the incoming payment, i.e., no funds are
//! required client-side to initiate this flow.
//! - [bLIP-55 / LSPS5] defines a protocol for sending webhook notifications to clients. This is
//! useful for notifying clients about incoming payments, channel expiries, etc.
//!
//! To get started, you'll want to setup a [`LiquidityManager`] and configure it to be the
//! [`CustomMessageHandler`] of your LDK node. You can then for example call
//! [`LiquidityManager::lsps1_client_handler`] / [`LiquidityManager::lsps2_client_handler`], or
//! [`LiquidityManager::lsps2_service_handler`], to access the respective client-side or
//! service-side handlers.
//!
//! [`LiquidityManager`] uses an eventing system to notify the user about important updates to the
//! protocol flow. To this end, you will need to handle events emitted via one of the event
//! handling methods provided by [`LiquidityManager`], e.g., [`LiquidityManager::next_event`].
//!
//! [bLIP-50 / LSPS0]: https://github.com/lightning/blips/blob/master/blip-0050.md
//! [bLIP-51 / LSPS1]: https://github.com/lightning/blips/blob/master/blip-0051.md
//! [bLIP-52 / LSPS2]: https://github.com/lightning/blips/blob/master/blip-0052.md
//! [bLIP-55 / LSPS5]: https://github.com/lightning/blips/pull/55/files
//! [`CustomMessageHandler`]: lightning::ln::peer_handler::CustomMessageHandler
//! [`LiquidityManager::next_event`]: crate::LiquidityManager::next_event
pub mod events;
pub mod lsps0;
pub mod lsps1;
pub mod lsps2;
pub mod lsps5;
pub mod message_queue;
pub mod persist;
pub mod utils;

/// A server-side configuration for [`LiquidityManager`].
///
/// Allows end-users to configure options when using the [`LiquidityManager`]
/// to provide liquidity services to clients.
#[derive(uniffi::Object)]
pub struct LiquidityServiceConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::LiquidityServiceConfig>,
}
#[uniffi::export]
impl LiquidityServiceConfig {
	/// Constructs a new LiquidityServiceConfig given each field
	#[uniffi::constructor]
	pub fn new(lsps1_service_config_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig>>, lsps2_service_config_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig>>, lsps5_service_config_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig>>, advertise_service_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::LiquidityServiceConfig {
			lsps1_service_config: lsps1_service_config_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			lsps2_service_config: lsps2_service_config_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			lsps5_service_config: lsps5_service_config_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			advertise_service: advertise_service_arg,
		}) }
	}
	/// Optional server-side configuration for LSPS1 channel requests.
	///
	/// The returned value is a copy: changing it does not change this LiquidityServiceConfig. To change this
	/// LiquidityServiceConfig, pass the changed value to `set_lsps1_service_config`.
	pub fn get_lsps1_service_config(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsps1_service_config;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional server-side configuration for LSPS1 channel requests.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LiquidityServiceConfig.
	pub fn set_lsps1_service_config(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::service::LSPS1ServiceConfig>>) {
		self.inner.write().unwrap().lsps1_service_config = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Optional server-side configuration for JIT channels
	/// should you want to support them.
	///
	/// The returned value is a copy: changing it does not change this LiquidityServiceConfig. To change this
	/// LiquidityServiceConfig, pass the changed value to `set_lsps2_service_config`.
	pub fn get_lsps2_service_config(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsps2_service_config;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional server-side configuration for JIT channels
	/// should you want to support them.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LiquidityServiceConfig.
	pub fn set_lsps2_service_config(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps2::service::LSPS2ServiceConfig>>) {
		self.inner.write().unwrap().lsps2_service_config = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Optional server-side configuration for LSPS5 webhook service.
	///
	/// The returned value is a copy: changing it does not change this LiquidityServiceConfig. To change this
	/// LiquidityServiceConfig, pass the changed value to `set_lsps5_service_config`.
	pub fn get_lsps5_service_config(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsps5_service_config;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional server-side configuration for LSPS5 webhook service.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LiquidityServiceConfig.
	pub fn set_lsps5_service_config(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps5::service::LSPS5ServiceConfig>>) {
		self.inner.write().unwrap().lsps5_service_config = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Controls whether the liquidity service should be advertised via setting the feature bit in
	/// node announcment and the init message.
	pub fn get_advertise_service(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).advertise_service;
		*inner_val
	}
	/// Controls whether the liquidity service should be advertised via setting the feature bit in
	/// node announcment and the init message.
	pub fn set_advertise_service(&self, val: bool) {
		self.inner.write().unwrap().advertise_service = val;
	}
	/// Creates a copy of this LiquidityServiceConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A client-side configuration for [`LiquidityManager`].
///
/// Allows end-user to configure options when using the [`LiquidityManager`]
/// to access liquidity services from a provider.
#[derive(uniffi::Object)]
pub struct LiquidityClientConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::LiquidityClientConfig>,
}
#[uniffi::export]
impl LiquidityClientConfig {
	/// Constructs a new LiquidityClientConfig given each field
	#[uniffi::constructor]
	pub fn new(lsps1_client_config_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig>>, lsps2_client_config_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig>>, lsps5_client_config_arg: Option<std::sync::Arc<crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::LiquidityClientConfig {
			lsps1_client_config: lsps1_client_config_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			lsps2_client_config: lsps2_client_config_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			lsps5_client_config: lsps5_client_config_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Optional client-side configuration for LSPS1 channel requests.
	///
	/// The returned value is a copy: changing it does not change this LiquidityClientConfig. To change this
	/// LiquidityClientConfig, pass the changed value to `set_lsps1_client_config`.
	pub fn get_lsps1_client_config(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsps1_client_config;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional client-side configuration for LSPS1 channel requests.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LiquidityClientConfig.
	pub fn set_lsps1_client_config(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::client::LSPS1ClientConfig>>) {
		self.inner.write().unwrap().lsps1_client_config = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Optional client-side configuration for JIT channels.
	///
	/// The returned value is a copy: changing it does not change this LiquidityClientConfig. To change this
	/// LiquidityClientConfig, pass the changed value to `set_lsps2_client_config`.
	pub fn get_lsps2_client_config(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsps2_client_config;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional client-side configuration for JIT channels.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LiquidityClientConfig.
	pub fn set_lsps2_client_config(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps2::client::LSPS2ClientConfig>>) {
		self.inner.write().unwrap().lsps2_client_config = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Optional client-side configuration for LSPS5 webhook service.
	///
	/// The returned value is a copy: changing it does not change this LiquidityClientConfig. To change this
	/// LiquidityClientConfig, pass the changed value to `set_lsps5_client_config`.
	pub fn get_lsps5_client_config(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).lsps5_client_config;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional client-side configuration for LSPS5 webhook service.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this LiquidityClientConfig.
	pub fn set_lsps5_client_config(&self, val: Option<std::sync::Arc<crate::lightning_liquidity::lsps5::client::LSPS5ClientConfig>>) {
		self.inner.write().unwrap().lsps5_client_config = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this LiquidityClientConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A synchroneous wrapper around [`LiquidityManager`] to be used in contexts where async is not
/// available.
#[derive(uniffi::Object)]
pub struct LiquidityManagerSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>>,
}
#[uniffi::export]
impl LiquidityManagerSync {
	/// Constructor for the [`LiquidityManagerSync`] with a custom time provider.
	///
	/// Wraps [`LiquidityManager::new_with_custom_time_provider`].
	#[uniffi::constructor]
	pub fn new_with_custom_time_provider(entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, channel_manager: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, kv_store_sync: std::sync::Arc<dyn crate::lightning::util::persist::KVStoreSync>, transaction_broadcaster: std::sync::Arc<dyn crate::lightning::chain::chaininterface::BroadcasterInterface>, service_config: Option<std::sync::Arc<crate::lightning_liquidity::LiquidityServiceConfig>>, client_config: Option<std::sync::Arc<crate::lightning_liquidity::LiquidityClientConfig>>, time_provider: Option<std::sync::Arc<dyn crate::lightning_liquidity::utils::time::TimeProvider>>) -> Result<Self, crate::IoError> {
		let mut ret = <lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>>::new_with_custom_time_provider(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }, crate::lightning::sign::NodeSignerAdapter { inner: node_signer }, std::sync::Arc::clone(&channel_manager.inner), crate::lightning::util::persist::KVStoreSyncAdapter { inner: kv_store_sync }, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter { inner: transaction_broadcaster }, service_config.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }), client_config.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }), crate::lightning_liquidity::utils::time::TimeProviderAdapter { inner: time_provider.unwrap_or_else(|| std::sync::Arc::new(crate::lightning_liquidity::utils::time::DefaultTimeProvider { inner: std::sync::RwLock::new(lightning_liquidity::utils::time::DefaultTimeProvider) }) as std::sync::Arc<dyn crate::lightning_liquidity::utils::time::TimeProvider>) });
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::Arc::new(res) }),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	/// Returns a [`Future`] that will complete when the next batch of pending messages is ready to
	/// be processed *or* we need to be repersisted.
	///
	/// Wraps [`LiquidityManager::get_pending_msgs_or_needs_persist_future`].
	pub fn get_pending_msgs_or_needs_persist_future(&self) -> std::sync::Arc<crate::lightning::util::wakers::Future> {
		let mut ret = self.inner.get_pending_msgs_or_needs_persist_future();
		std::sync::Arc::new(crate::lightning::util::wakers::Future { inner: std::sync::RwLock::new(Some(ret)) })
	}
	/// Blocks the current thread until next event is ready and returns it.
	///
	/// Typically you would spawn a thread or task that calls this in a loop.
	///
	/// **Note**: Users must handle events as soon as possible to avoid an increased event queue
	/// memory footprint. We will start dropping any generated events after
	/// [`MAX_EVENT_QUEUE_SIZE`] has been reached.
	///
	/// [`MAX_EVENT_QUEUE_SIZE`]: crate::events::MAX_EVENT_QUEUE_SIZE
	pub fn wait_next_event(&self) -> crate::lightning_liquidity::events::LiquidityEvent {
		let mut ret = self.inner.wait_next_event();
		crate::lightning_liquidity::events::LiquidityEvent::from_native(&ret)
	}
	/// Returns `Some` if an event is ready.
	///
	/// Wraps [`LiquidityManager::next_event`].
	pub fn next_event(&self) -> Option<crate::lightning_liquidity::events::LiquidityEvent> {
		let mut ret = self.inner.next_event();
		ret.map(|inner_ret| crate::lightning_liquidity::events::LiquidityEvent::from_native(&inner_ret))
	}
	/// Returns and clears all events without blocking.
	///
	/// Wraps [`LiquidityManager::get_and_clear_pending_events`].
	pub fn get_and_clear_pending_events(&self) -> Vec<crate::lightning_liquidity::events::LiquidityEvent> {
		let mut ret = self.inner.get_and_clear_pending_events();
		ret.into_iter().map(|inner_ret| crate::lightning_liquidity::events::LiquidityEvent::from_native(&inner_ret)).collect()
	}
	/// Persists the state of the service handlers towards the given [`KVStoreSync`] implementation.
	///
	/// Returns `true` if it persisted service handler data.
	///
	/// Wraps [`LiquidityManager::persist`].
	pub fn persist(&self) -> Result<bool, crate::IoError> {
		let mut ret = self.inner.persist();
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	/// Returns a reference to the LSPS0 client-side handler.
	///
	/// Wraps [`LiquidityManager::lsps0_client_handler`].
	///
	/// The returned LSPS0ClientHandler is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn lsps0_client_handler(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps0::client::LSPS0ClientHandler> {
		let view_owner = std::sync::Arc::clone(&self.inner);
		let view_res = crate::OwnedGuard::<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, crate::lightning_liquidity::lsps0::client::LSPS0ClientHandlerLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.lsps0_client_handler();
			Ok::<_, core::convert::Infallible>((ret, ()))
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning_liquidity::lsps0::client::LSPS0ClientHandler { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }
	}
	/// Returns a reference to the LSPS1 client-side handler.
	///
	/// Wraps [`LiquidityManager::lsps1_client_handler`].
	///
	/// The returned LSPS1ClientHandler is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn lsps1_client_handler(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::client::LSPS1ClientHandler>> {
		let view_owner = std::sync::Arc::clone(&self.inner);
		let view_res = crate::OwnedGuard::<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, crate::lightning_liquidity::lsps1::client::LSPS1ClientHandlerLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.lsps1_client_handler();
			match ret { Some(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning_liquidity::lsps1::client::LSPS1ClientHandler { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Returns a reference to the LSPS1 server-side handler.
	///
	/// Wraps [`LiquidityManager::lsps1_service_handler`].
	///
	/// The returned LSPS1ServiceHandlerSync is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn lsps1_service_handler(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps1::service::LSPS1ServiceHandlerSync>> {
		let view_owner = std::sync::Arc::clone(&self.inner);
		let view_res = crate::OwnedGuard::<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, crate::lightning_liquidity::lsps1::service::LSPS1ServiceHandlerSyncLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.lsps1_service_handler();
			match ret { Some(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning_liquidity::lsps1::service::LSPS1ServiceHandlerSync { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Returns a reference to the LSPS2 client-side handler.
	///
	/// Wraps [`LiquidityManager::lsps2_client_handler`].
	///
	/// The returned LSPS2ClientHandler is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn lsps2_client_handler(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps2::client::LSPS2ClientHandler>> {
		let view_owner = std::sync::Arc::clone(&self.inner);
		let view_res = crate::OwnedGuard::<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, crate::lightning_liquidity::lsps2::client::LSPS2ClientHandlerLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.lsps2_client_handler();
			match ret { Some(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning_liquidity::lsps2::client::LSPS2ClientHandler { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Returns a reference to the LSPS2 server-side handler.
	///
	/// Wraps [`LiquidityManager::lsps2_service_handler`].
	///
	/// The returned LSPS2ServiceHandlerSync is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn lsps2_service_handler(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps2::service::LSPS2ServiceHandlerSync>> {
		let view_owner = std::sync::Arc::clone(&self.inner);
		let view_res = crate::OwnedGuard::<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, crate::lightning_liquidity::lsps2::service::LSPS2ServiceHandlerSyncLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.lsps2_service_handler();
			match ret { Some(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning_liquidity::lsps2::service::LSPS2ServiceHandlerSync { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Returns a reference to the LSPS5 client-side handler.
	///
	/// Wraps [`LiquidityManager::lsps5_client_handler`].
	///
	/// The returned LSPS5ClientHandler is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn lsps5_client_handler(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps5::client::LSPS5ClientHandler>> {
		let view_owner = std::sync::Arc::clone(&self.inner);
		let view_res = crate::OwnedGuard::<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, crate::lightning_liquidity::lsps5::client::LSPS5ClientHandlerLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.lsps5_client_handler();
			match ret { Some(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning_liquidity::lsps5::client::LSPS5ClientHandler { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
	/// Returns a reference to the LSPS5 server-side handler.
	///
	/// Wraps [`LiquidityManager::lsps5_service_handler`].
	///
	/// The returned LSPS5ServiceHandler is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn lsps5_service_handler(&self) -> Option<std::sync::Arc<crate::lightning_liquidity::lsps5::service::LSPS5ServiceHandler>> {
		let view_owner = std::sync::Arc::clone(&self.inner);
		let view_res = crate::OwnedGuard::<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, crate::lightning_liquidity::lsps5::service::LSPS5ServiceHandlerLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.lsps5_service_handler();
			match ret { Some(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning_liquidity::lsps5::service::LSPS5ServiceHandler { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
}

// (Reached by foreign code through the as_custom_message_reader view below)
impl crate::lightning::ln::wire::CustomMessageReader for LiquidityManagerSync {
	fn read(&self, message_type: u16, buffer: Vec<u8>) -> Result<Option<std::sync::Arc<dyn crate::lightning::ln::wire::Type>>, crate::lightning::ln::msgs::DecodeError> {
		let mut ret = lightning::ln::wire::CustomMessageReader::read(&*self.inner, message_type, &mut &buffer[..]);
		match ret {
			Ok(res) => Ok(res.map(|inner_ret| (std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::RawLSPSMessage { inner: std::sync::RwLock::new(inner_ret) }) as std::sync::Arc<dyn crate::lightning::ln::wire::Type>))),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
}

// (Reached by foreign code through the as_custom_message_handler view below)
impl crate::lightning::ln::peer_handler::CustomMessageHandler for LiquidityManagerSync {
	fn read(&self, message_type: u16, buffer: Vec<u8>) -> Result<Option<std::sync::Arc<dyn crate::lightning::ln::wire::Type>>, crate::lightning::ln::msgs::DecodeError> {
		let mut ret = lightning::ln::wire::CustomMessageReader::read(&*self.inner, message_type, &mut &buffer[..]);
		match ret {
			Ok(res) => Ok(res.map(|inner_ret| (std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::RawLSPSMessage { inner: std::sync::RwLock::new(inner_ret) }) as std::sync::Arc<dyn crate::lightning::ln::wire::Type>))),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	fn handle_custom_message(&self, msg: std::sync::Arc<dyn crate::lightning::ln::wire::Type>, sender_node_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::peer_handler::CustomMessageHandler::handle_custom_message(&*self.inner, <lightning_liquidity::lsps0::ser::RawLSPSMessage as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &crate::lightning::ln::wire::Type::write(&*msg)[..]).expect("the passed Type is not the RawLSPSMessage the native implementation takes"), sender_node_id);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn get_and_clear_pending_msg(&self) -> Vec<crate::tuples::TuplePublicKeyType> {
		let mut ret = lightning::ln::peer_handler::CustomMessageHandler::get_and_clear_pending_msg(&*self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TuplePublicKeyType { a: orig_a, b: (std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::RawLSPSMessage { inner: std::sync::RwLock::new(orig_b) }) as std::sync::Arc<dyn crate::lightning::ln::wire::Type>), } }).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::peer_handler::CustomMessageHandler::peer_disconnected(&*self.inner, their_node_id);
		ret
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::peer_handler::CustomMessageHandler::peer_connected(&*self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::peer_handler::CustomMessageHandler::provided_node_features(&*self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::peer_handler::CustomMessageHandler::provided_init_features(&*self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
}

#[uniffi::export]
impl LiquidityManagerSync {
	/// This LiquidityManagerSync as an implementation of CustomMessageReader (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_custom_message_reader(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::ln::wire::CustomMessageReader> {
		self
	}
	/// This LiquidityManagerSync as an implementation of CustomMessageHandler (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_custom_message_handler(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::ln::peer_handler::CustomMessageHandler> {
		self
	}
}
