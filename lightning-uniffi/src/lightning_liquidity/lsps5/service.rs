// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Service implementation for LSPS5 webhook registration.

/// Server-side configuration options for LSPS5 Webhook Registration.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct LSPS5ServiceConfig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::service::LSPS5ServiceConfig>,
}
impl core::fmt::Debug for LSPS5ServiceConfig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl LSPS5ServiceConfig {
	/// Constructs a new LSPS5ServiceConfig given each field
	#[uniffi::constructor]
	pub fn new(max_webhooks_per_client_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::service::LSPS5ServiceConfig {
			max_webhooks_per_client: max_webhooks_per_client_arg,
		}) }
	}
	/// Constructs a LSPS5ServiceConfig with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Maximum number of webhooks allowed per client.
	pub fn get_max_webhooks_per_client(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_webhooks_per_client;
		*inner_val
	}
	/// Maximum number of webhooks allowed per client.
	pub fn set_max_webhooks_per_client(&self, val: u32) {
		self.inner.write().unwrap().max_webhooks_per_client = val;
	}
	/// Creates a copy of this LSPS5ServiceConfig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Service-side handler for the [`bLIP-55 / LSPS5`] webhook registration protocol.
///
/// Runs on the LSP (server) side. Stores and manages client-registered webhooks,
/// enforces per-client limits and retention policies, and emits signed JSON-RPC
/// notifications to each webhook endpoint when events occur.
///
/// # Core Responsibilities
/// - Handle incoming JSON-RPC requests:
///   - `lsps5.set_webhook` -> insert or replace a webhook, enforce [`max_webhooks_per_client`],
/// and send an initial [`lsps5.webhook_registered`] notification if new or changed.
///   - `lsps5.list_webhooks` -> return all registered [`app_name`]s via response.
///   - `lsps5.remove_webhook` -> delete a named webhook or return [`app_name_not_found`] error.
/// - Prune stale webhooks after a client has no open channels and no activity for at least
/// [`MIN_WEBHOOK_RETENTION_DAYS`].
/// - Sign and enqueue outgoing webhook notifications:
///   - Construct JSON-RPC 2.0 Notification objects [`WebhookNotification`],
///   - Timestamp and LN-style zbase32-sign each payload,
///   - Emit [`LSPS5ServiceEvent::SendWebhookNotification`] with HTTP headers.
///
/// # Security & Spec Compliance
/// - All notifications are signed with the LSP's node key according to bLIP-50/LSPS0.
/// - Clients must validate signature, timestamp (±10 min), and replay protection via
///   `LSPS5ClientHandler::parse_webhook_notification`.
/// - Webhook endpoints use only HTTPS and must guard against unauthorized calls.
///
/// [`bLIP-55 / LSPS5`]: https://github.com/lightning/blips/pull/55/files
/// [`max_webhooks_per_client`]: super::service::LSPS5ServiceConfig::max_webhooks_per_client
/// [`app_name_not_found`]: super::msgs::LSPS5ProtocolError::AppNameNotFound
/// [`WebhookNotification`]: super::msgs::WebhookNotification
/// [`LSPS5ServiceEvent::SendWebhookNotification`]: super::event::LSPS5ServiceEvent::SendWebhookNotification
/// [`app_name`]: super::msgs::LSPS5AppName
/// [`lsps5.webhook_registered`]: super::msgs::WebhookNotificationMethod::LSPS5WebhookRegistered
///
/// This is a view of the LiquidityManagerSync whose method returned it, as that object was at the time:
/// later changes to the LiquidityManagerSync do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct LSPS5ServiceHandler {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<LSPS5ServiceHandlerLifetime>>>,
}
/// Names the native LSPS5ServiceHandler at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct LSPS5ServiceHandlerLifetime;
impl crate::GuardLifetime for LSPS5ServiceHandlerLifetime {
	type Guard<'a> = &'a lightning_liquidity::lsps5::service::LSPS5ServiceHandler<std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::AnyWatch, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::sign::AnyEntropySource, crate::lightning::sign::AnyNodeSigner, crate::lightning::sign::AnySignerProvider, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::routing::router::AnyRouter, crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>>, crate::lightning::sign::AnyNodeSigner, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::AnyKVStoreSync>, crate::lightning_liquidity::utils::time::AnyTimeProvider>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s &'static lightning_liquidity::lsps5::service::LSPS5ServiceHandler<std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::AnyWatch, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::sign::AnyEntropySource, crate::lightning::sign::AnyNodeSigner, crate::lightning::sign::AnySignerProvider, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::routing::router::AnyRouter, crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>>, crate::lightning::sign::AnyNodeSigner, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::AnyKVStoreSync>, crate::lightning_liquidity::utils::time::AnyTimeProvider>) -> &'s &'a lightning_liquidity::lsps5::service::LSPS5ServiceHandler<std::sync::Arc<lightning::ln::channelmanager::ChannelManager<crate::lightning::chain::AnyWatch, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::sign::AnyEntropySource, crate::lightning::sign::AnyNodeSigner, crate::lightning::sign::AnySignerProvider, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::routing::router::AnyRouter, crate::lightning::onion_message::messenger::AnyMessageRouter, crate::lightning::util::logger::AnyLogger>>, crate::lightning::sign::AnyNodeSigner, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::AnyKVStoreSync>, crate::lightning_liquidity::utils::time::AnyTimeProvider> { guard }
}
#[uniffi::export]
impl LSPS5ServiceHandler {
	/// Notify the LSP service that the client has one or more incoming payments pending.
	///
	/// SHOULD be called by your LSP application logic as soon as you detect an incoming
	/// payment (HTLC or future mechanism) for `client_id`.
	/// This builds a [`WebhookNotificationMethod::LSPS5PaymentIncoming`] webhook notification, signs it with your
	/// node key, and enqueues HTTP POSTs to all registered webhook URLs for that client.
	///
	/// This may fail if a similar notification was sent too recently,
	/// violating the notification cooldown period defined in [`NOTIFICATION_COOLDOWN_TIME`].
	///
	/// # Parameters
	/// - `client_id`: the client's node-ID whose webhooks should be invoked.
	///
	/// [`WebhookNotificationMethod::LSPS5PaymentIncoming`]: super::msgs::WebhookNotificationMethod::LSPS5PaymentIncoming
	/// [`NOTIFICATION_COOLDOWN_TIME`]: super::service::NOTIFICATION_COOLDOWN_TIME
	pub fn notify_payment_incoming(&self, client_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS5ServiceHandler was freed and can no longer be used").get();
		let mut ret = this_guard.notify_payment_incoming(client_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from_native(&e)),
		}
	}
	/// Notify that an HTLC or other time-bound contract is expiring soon.
	///
	/// SHOULD be called by your LSP application logic when a channel contract for `client_id`
	/// is within 24 blocks of timeout, and the timeout would cause a channel closure.
	/// Builds a [`WebhookNotificationMethod::LSPS5ExpirySoon`] notification including
	/// the `timeout` block height, signs it, and enqueues HTTP POSTs to the client's
	/// registered webhooks.
	///
	/// This may fail if a similar notification was sent too recently,
	/// violating the notification cooldown period defined in [`NOTIFICATION_COOLDOWN_TIME`].
	///
	/// # Parameters
	/// - `client_id`: the client's node-ID whose webhooks should be invoked.
	/// - `timeout`: the block height at which the channel contract will expire.
	///
	/// [`WebhookNotificationMethod::LSPS5ExpirySoon`]: super::msgs::WebhookNotificationMethod::LSPS5ExpirySoon
	/// [`NOTIFICATION_COOLDOWN_TIME`]: super::service::NOTIFICATION_COOLDOWN_TIME
	pub fn notify_expiry_soon(&self, client_id: bitcoin::secp256k1::PublicKey, timeout: u32) -> Result<(), crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS5ServiceHandler was freed and can no longer be used").get();
		let mut ret = this_guard.notify_expiry_soon(client_id, timeout);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from_native(&e)),
		}
	}
	/// Notify that the LSP intends to manage liquidity (e.g. close or splice) on client channels.
	///
	/// SHOULD be called by your LSP application logic when you decide to reclaim or adjust
	/// liquidity for `client_id`. Builds a [`WebhookNotificationMethod::LSPS5LiquidityManagementRequest`] notification,
	/// signs it, and sends it to all of the client's registered webhook URLs.
	///
	/// This may fail if a similar notification was sent too recently,
	/// violating the notification cooldown period defined in [`NOTIFICATION_COOLDOWN_TIME`].
	///
	/// # Parameters
	/// - `client_id`: the client's node-ID whose webhooks should be invoked.
	///
	/// [`WebhookNotificationMethod::LSPS5LiquidityManagementRequest`]: super::msgs::WebhookNotificationMethod::LSPS5LiquidityManagementRequest
	/// [`NOTIFICATION_COOLDOWN_TIME`]: super::service::NOTIFICATION_COOLDOWN_TIME
	pub fn notify_liquidity_management_request(&self, client_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS5ServiceHandler was freed and can no longer be used").get();
		let mut ret = this_guard.notify_liquidity_management_request(client_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from_native(&e)),
		}
	}
	/// Notify that the client has one or more pending BOLT Onion Messages.
	///
	/// SHOULD be called by your LSP application logic when you receive Onion Messages
	/// for `client_id` while the client is offline. Builds a [`WebhookNotificationMethod::LSPS5OnionMessageIncoming`]
	/// notification, signs it, and enqueues HTTP POSTs to each registered webhook.
	///
	/// This may fail if a similar notification was sent too recently,
	/// violating the notification cooldown period defined in [`NOTIFICATION_COOLDOWN_TIME`].
	///
	/// # Parameters
	/// - `client_id`: the client's node-ID whose webhooks should be invoked.
	///
	/// [`WebhookNotificationMethod::LSPS5OnionMessageIncoming`]: super::msgs::WebhookNotificationMethod::LSPS5OnionMessageIncoming
	/// [`NOTIFICATION_COOLDOWN_TIME`]: super::service::NOTIFICATION_COOLDOWN_TIME
	pub fn notify_onion_message_incoming(&self, client_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS5ServiceHandler was freed and can no longer be used").get();
		let mut ret = this_guard.notify_onion_message_incoming(client_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from_native(&e)),
		}
	}
	/// Releases the native LSPS5ServiceHandler and this view's share of the LiquidityManagerSync it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
}

/// Minimum number of days to retain webhooks after a client's last channel is closed.
///
/// (The native constant `lightning_liquidity::lsps5::service::MIN_WEBHOOK_RETENTION_DAYS`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn min_webhook_retention_days() -> std::time::Duration {
	let mut ret = lightning_liquidity::lsps5::service::MIN_WEBHOOK_RETENTION_DAYS;
	ret
}

/// Interval for pruning stale webhooks.
///
/// (The native constant `lightning_liquidity::lsps5::service::PRUNE_STALE_WEBHOOKS_INTERVAL_DAYS`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn prune_stale_webhooks_interval_days() -> std::time::Duration {
	let mut ret = lightning_liquidity::lsps5::service::PRUNE_STALE_WEBHOOKS_INTERVAL_DAYS;
	ret
}

/// Default maximum number of webhooks allowed per client.
///
/// (The native constant `lightning_liquidity::lsps5::service::DEFAULT_MAX_WEBHOOKS_PER_CLIENT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn default_max_webhooks_per_client() -> u32 {
	let mut ret = lightning_liquidity::lsps5::service::DEFAULT_MAX_WEBHOOKS_PER_CLIENT;
	ret
}

/// Default notification cooldown time in minutes.
///
/// (The native constant `lightning_liquidity::lsps5::service::NOTIFICATION_COOLDOWN_TIME`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn notification_cooldown_time() -> std::time::Duration {
	let mut ret = lightning_liquidity::lsps5::service::NOTIFICATION_COOLDOWN_TIME;
	ret
}
