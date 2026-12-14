// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Client implementation for LSPS5 webhook registration.

/// Configuration for the LSPS5 client
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct LSPS5ClientConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::client::LSPS5ClientConfig>,
}
impl core::fmt::Debug for LSPS5ClientConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl LSPS5ClientConfig {
	/// Constructs a new LSPS5ClientConfig given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::client::LSPS5ClientConfig {
		}) }
	}
	/// Constructs a LSPS5ClientConfig with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Creates a copy of this LSPS5ClientConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Client-side handler for the LSPS5 (bLIP-55) webhook registration protocol.
///
/// `LSPS5ClientHandler` is the primary interface for LSP clients
/// to register, list, and remove webhook endpoints with an LSP.
///
/// This handler is intended for use on the client-side (e.g., a mobile app)
/// which has access to the node's keys and can send/receive peer messages.
///
/// For validating incoming webhook notifications on a server, see [`LSPS5Validator`].
///
/// # Core Capabilities
///
///  - `set_webhook(peer, app_name, url)` -> register or update a webhook [`lsps5.set_webhook`]
///  - `list_webhooks(peer)` -> retrieve all registered webhooks [`lsps5.list_webhooks`]
///  - `remove_webhook(peer, name)` -> delete a webhook [`lsps5.remove_webhook`]
///
/// [`bLIP-55 / LSPS5 specification`]: https://github.com/lightning/blips/pull/55/files
/// [`lsps5.set_webhook`]: super::msgs::LSPS5Request::SetWebhook
/// [`lsps5.list_webhooks`]: super::msgs::LSPS5Request::ListWebhooks
/// [`lsps5.remove_webhook`]: super::msgs::LSPS5Request::RemoveWebhook
/// [`LSPS5Validator`]: super::validator::LSPS5Validator
///
/// This is a view of the LiquidityManagerSync whose method returned it, as that object was at the time:
/// later changes to the LiquidityManagerSync do not show through it. It keeps that value alive until it is
/// destroyed or `free`d, after which calling it panics.
#[derive(uniffi::Object)]
pub struct LSPS5ClientHandler {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<lightning_liquidity::LiquidityManagerSync<crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::WatchAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter, crate::lightning::sign::EntropySourceAdapter, crate::lightning::sign::NodeSignerAdapter, crate::lightning::sign::SignerProviderAdapter, crate::lightning::chain::chaininterface::FeeEstimatorAdapter, crate::lightning::routing::router::RouterAdapter, crate::lightning::onion_message::messenger::MessageRouterAdapter, crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::util::persist::KVStoreSyncAdapter, crate::lightning_liquidity::utils::time::TimeProviderAdapter, crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, LSPS5ClientHandlerLifetime>>>,
}
/// Names the native LSPS5ClientHandler at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct LSPS5ClientHandlerLifetime;
impl crate::GuardLifetime for LSPS5ClientHandlerLifetime {
	type Guard<'a> = &'a lightning_liquidity::lsps5::client::LSPS5ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s &'static lightning_liquidity::lsps5::client::LSPS5ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>>) -> &'s &'a lightning_liquidity::lsps5::client::LSPS5ClientHandler<crate::lightning::sign::EntropySourceAdapter, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::KVStoreSyncAdapter>> { guard }
}
#[uniffi::export]
impl LSPS5ClientHandler {
	/// Register or update a webhook endpoint under a human-readable name.
	///
	/// Sends a `lsps5.set_webhook` JSON-RPC request to the given LSP peer.
	///
	/// # Parameters
	/// - `counterparty_node_id`: The LSP node ID to contact.
	/// - `app_name`: A UTF-8 name for this webhook.
	/// - `webhook_url`: HTTPS URL for push notifications.
	///
	/// # Returns
	/// A unique `LSPSRequestId` for correlating the asynchronous response.
	///
	/// Response from the LSP peer will be provided asynchronously through a
	/// [`LSPS5Response::SetWebhook`] or [`LSPS5Response::SetWebhookError`] message, and this client
	/// will then enqueue either a [`WebhookRegistered`] or [`WebhookRegistrationFailed`] event.
	///
	/// **Note**: Ensure the app name is valid and its length does not exceed [`MAX_APP_NAME_LENGTH`].
	/// Also ensure the URL is valid, has HTTPS protocol, its length does not exceed [`MAX_WEBHOOK_URL_LENGTH`]
	/// and that the URL points to a public host.
	///
	/// Your request may fail if you recently opened a channel or started an LSPS1 / LSPS2 flow.
	/// Please retry shortly.
	///
	/// [`MAX_WEBHOOK_URL_LENGTH`]: super::msgs::MAX_WEBHOOK_URL_LENGTH
	/// [`MAX_APP_NAME_LENGTH`]: super::msgs::MAX_APP_NAME_LENGTH
	/// [`WebhookRegistered`]: super::event::LSPS5ClientEvent::WebhookRegistered
	/// [`WebhookRegistrationFailed`]: super::event::LSPS5ClientEvent::WebhookRegistrationFailed
	/// [`LSPS5Response::SetWebhook`]: super::msgs::LSPS5Response::SetWebhook
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn set_webhook(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, app_name: String, webhook_url: String) -> Result<std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps5::msgs::LSPS5Error> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS5ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.set_webhook(counterparty_node_id, app_name, webhook_url);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&e)),
		}
	}
	/// List all webhook names currently registered with the LSP.
	///
	/// Sends a `lsps5.list_webhooks` JSON-RPC request to the peer.
	///
	/// # Parameters
	/// - `counterparty_node_id`: The LSP node ID to query.
	///
	/// # Returns
	/// A unique `LSPSRequestId` for correlating the asynchronous response.
	///
	/// Response from the LSP peer will be provided asynchronously through a
	/// [`LSPS5Response::ListWebhooks`] message, and this client
	/// will then enqueue a [`WebhooksListed`] event.
	///
	/// [`WebhooksListed`]: super::event::LSPS5ClientEvent::WebhooksListed
	/// [`LSPS5Response::ListWebhooks`]: super::msgs::LSPS5Response::ListWebhooks
	pub fn list_webhooks(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS5ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.list_webhooks(counterparty_node_id);
		std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(ret) })
	}
	/// Remove a previously registered webhook by its name.
	///
	/// Sends a `lsps5.remove_webhook` JSON-RPC request to the peer.
	///
	/// # Parameters
	/// - `counterparty_node_id`: The LSP node ID to contact.
	/// - `app_name`: The name of the webhook to remove.
	///
	/// # Returns
	/// A unique `LSPSRequestId` for correlating the asynchronous response.
	///
	/// Response from the LSP peer will be provided asynchronously through a
	/// [`LSPS5Response::RemoveWebhook`] or [`LSPS5Response::RemoveWebhookError`] message, and this client
	/// will then enqueue either a [`WebhookRemoved`] or [`WebhookRemovalFailed`] event.
	///
	/// [`WebhookRemoved`]: super::event::LSPS5ClientEvent::WebhookRemoved
	/// [`WebhookRemovalFailed`]: super::event::LSPS5ClientEvent::WebhookRemovalFailed
	/// [`LSPS5Response::RemoveWebhook`]: super::msgs::LSPS5Response::RemoveWebhook
	/// [`LSPS5Response::RemoveWebhookError`]: super::msgs::LSPS5Response::RemoveWebhookError
	pub fn remove_webhook(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, app_name: String) -> Result<std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps5::msgs::LSPS5Error> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS5ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.remove_webhook(counterparty_node_id, app_name);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&e)),
		}
	}
	/// Releases the native LSPS5ClientHandler and this view's share of the LiquidityManagerSync it borrows from,
	/// without waiting for this object to be destroyed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap().take();
		drop(freed);
	}
}
