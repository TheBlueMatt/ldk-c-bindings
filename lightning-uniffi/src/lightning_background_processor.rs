// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities that take care of tasks that (1) need to happen periodically to keep Rust-Lightning
//! running properly, and (2) either can or should be run in the background.
//!See docs for [`BackgroundProcessor`] for more details.

/// `BackgroundProcessor` takes care of tasks that (1) need to happen periodically to keep
/// Rust-Lightning running properly, and (2) either can or should be run in the background. Its
/// responsibilities are:
/// * Processing [`Event`]s with a user-provided [`EventHandler`].
/// * Monitoring whether the [`ChannelManager`] needs to be re-persisted to disk, and if so,
///   writing it to disk/backups by invoking the callback given to it at startup.
///   [`ChannelManager`] persistence should be done in the background.
/// * Calling [`ChannelManager::timer_tick_occurred`], [`ChainMonitor::rebroadcast_pending_claims`]
///   and [`PeerManager::timer_tick_occurred`] at the appropriate intervals.
/// * Calling [`NetworkGraph::remove_stale_channels_and_tracking`] (if a [`GossipSync`] with a
///   [`NetworkGraph`] is provided to [`BackgroundProcessor::start`]).
///
/// It will also call [`PeerManager::process_events`] periodically though this shouldn't be relied
/// upon as doing so may result in high latency.
///
/// # Note
///
/// If [`ChannelManager`] persistence fails and the persisted manager becomes out-of-date, then
/// there is a risk of channels force-closing on startup when the manager realizes it's outdated.
/// However, as long as [`ChannelMonitor`] backups are sound, no funds besides those used for
/// unilateral chain closure fees are at risk.
///
/// [`ChannelManager`]: lightning::ln::channelmanager::ChannelManager
/// [`ChannelManager::timer_tick_occurred`]: lightning::ln::channelmanager::ChannelManager::timer_tick_occurred
/// [`ChainMonitor::rebroadcast_pending_claims`]: lightning::chain::chainmonitor::ChainMonitor::rebroadcast_pending_claims
/// [`ChannelMonitor`]: lightning::chain::channelmonitor::ChannelMonitor
/// [`Event`]: lightning::events::Event
/// [`PeerManager::timer_tick_occurred`]: lightning::ln::peer_handler::PeerManager::timer_tick_occurred
/// [`PeerManager::process_events`]: lightning::ln::peer_handler::PeerManager::process_events
///BackgroundProcessor will immediately stop on drop. It should be stored until shutdown.
///
/// A BackgroundProcessor keeps the trait implementations it is given alive for as long as it holds
/// them. An implementation given to a BackgroundProcessor must not, in turn, keep that
/// BackgroundProcessor alive - directly or through other objects: neither would ever be freed. An
/// implementation which needs the BackgroundProcessor holds a weak reference (of its language) to
/// the very object the application keeps, or releases its reference at shutdown. See "Object
/// lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object)]
pub struct BackgroundProcessor {
	/// The underlying native Rust object, taken (leaving None) by consuming methods, after
	/// which any use of this object panics
	pub(crate) inner: std::sync::RwLock<Option<lightning_background_processor::BackgroundProcessor>>,
}
#[uniffi::export]
impl BackgroundProcessor {
	/// Start a background thread that takes care of responsibilities enumerated in the [top-level
	/// documentation].
	///
	/// The thread runs indefinitely unless the object is dropped, [`stop`] is called, or
	/// [`KVStoreSync`] returns an error. In case of an error, the error is retrieved by calling
	/// either [`join`] or [`stop`].
	///
	/// # Data Persistence
	///
	/// [`KVStoreSync`] is responsible for writing out the [`ChannelManager`] to disk, and/or
	/// uploading to one or more backup services. See [`ChannelManager::write`] for writing out a
	/// [`ChannelManager`]. See the `lightning-persister` crate for LDK's
	/// provided implementation.
	///
	/// [`KVStoreSync`] is also responsible for writing out the [`NetworkGraph`] to disk, if
	/// [`GossipSync`] is supplied. See [`NetworkGraph::write`] for writing out a [`NetworkGraph`].
	/// See the `lightning-persister` crate for LDK's provided implementation.
	///
	/// Typically, users should either implement [`KVStoreSync`] to never return an
	/// error or call [`join`] and handle any error that may arise. For the latter case,
	/// `BackgroundProcessor` must be restarted by calling `start` again after handling the error.
	///
	/// # Event Handling
	///
	/// `event_handler` is responsible for handling events that users should be notified of (e.g.,
	/// payment failed). [`BackgroundProcessor`] may decorate the given [`EventHandler`] with common
	/// functionality implemented by other handlers.
	///
	/// (documentation truncated - see the rust-lightning documentation)
	///
	/// The returned BackgroundProcessor keeps the implementations passed as `kv_store`, `event_handler`
	/// and `logger` alive for as long as it holds them.
	#[uniffi::constructor]
	pub fn start(kv_store: std::sync::Arc<crate::lightning::util::persist::AnyKVStoreSync>, event_handler: std::sync::Arc<crate::lightning::events::AnyEventHandler>, chain_monitor: std::sync::Arc<crate::lightning::chain::chainmonitor::ChainMonitor>, channel_manager: std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>, onion_messenger: Option<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessenger>>, gossip_sync: crate::lightning_background_processor::GossipSync, peer_manager: std::sync::Arc<crate::lightning::ln::peer_handler::PeerManager>, liquidity_manager: Option<std::sync::Arc<crate::lightning_liquidity::LiquidityManagerSync>>, sweeper: Option<std::sync::Arc<crate::lightning::util::sweep::OutputSweeperSync>>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>, scorer: Option<std::sync::Arc<crate::lightning::routing::scoring::MultiThreadedLockableScore>>) -> Self {
		let mut ret = <lightning_background_processor::BackgroundProcessor>::start(Clone::clone(&*kv_store), Clone::clone(&*event_handler), std::sync::Arc::clone(&chain_monitor.inner), std::sync::Arc::clone(&channel_manager.inner), onion_messenger.map(|inner_arg| std::sync::Arc::clone(&inner_arg.inner)), gossip_sync.into_native(), std::sync::Arc::clone(&peer_manager.inner), liquidity_manager.map(|inner_arg| std::sync::Arc::clone(&inner_arg.inner)), sweeper.map(|inner_arg| std::sync::Arc::clone(&inner_arg.inner)), Clone::clone(&*logger), scorer.map(|inner_arg| std::sync::Arc::clone(&inner_arg.inner)));
		Self { inner: std::sync::RwLock::new(Some(ret)) }
	}
	/// Join `BackgroundProcessor`'s thread, returning any error that occurred while persisting
	/// [`ChannelManager`].
	///
	/// # Panics
	///
	/// This function panics if the background thread has panicked such as while persisting or
	/// handling events.
	///
	/// [`ChannelManager`]: lightning::ln::channelmanager::ChannelManager
	pub fn join(&self) -> Result<(), crate::IoError> {
		let mut this = self.inner.write().unwrap().take().expect("BackgroundProcessor was consumed by an earlier call and can no longer be used");
		let mut ret = this.join();
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
	/// Stop `BackgroundProcessor`'s thread, returning any error that occurred while persisting
	/// [`ChannelManager`].
	///
	/// # Panics
	///
	/// This function panics if the background thread has panicked such as while persisting or
	/// handling events.
	///
	/// [`ChannelManager`]: lightning::ln::channelmanager::ChannelManager
	pub fn stop(&self) -> Result<(), crate::IoError> {
		let mut this = self.inner.write().unwrap().take().expect("BackgroundProcessor was consumed by an earlier call and can no longer be used");
		let mut ret = this.stop();
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::IoError::from_native(&e)),
		}
	}
}

/// Either [`P2PGossipSync`] or [`RapidGossipSync`].
#[derive(Clone, uniffi::Enum)]
pub enum GossipSync {
	/// Gossip sync via the lightning peer-to-peer network as defined by BOLT 7.
	P2P(std::sync::Arc<crate::lightning::routing::gossip::P2PGossipSync>),
	/// Rapid gossip sync from a trusted server.
	Rapid(std::sync::Arc<crate::lightning_rapid_gossip_sync::RapidGossipSync>),
	/// No gossip sync.
	None,
}
impl GossipSync {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_background_processor::GossipSync<std::sync::Arc<lightning::routing::gossip::P2PGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::routing::utxo::AnyUtxoLookup, crate::lightning::util::logger::AnyLogger>>, std::sync::Arc<lightning_rapid_gossip_sync::RapidGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::util::logger::AnyLogger>>, std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::routing::utxo::AnyUtxoLookup, crate::lightning::util::logger::AnyLogger>) -> Self {
		match native {
			lightning_background_processor::GossipSync::P2P(orig_a, ..) => GossipSync::P2P(std::sync::Arc::new(crate::lightning::routing::gossip::P2PGossipSync { inner: std::sync::Arc::clone(orig_a) })),
			lightning_background_processor::GossipSync::Rapid(orig_a, ..) => GossipSync::Rapid(std::sync::Arc::new(crate::lightning_rapid_gossip_sync::RapidGossipSync { inner: std::sync::Arc::clone(orig_a) })),
			lightning_background_processor::GossipSync::None => GossipSync::None,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of GossipSync are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_background_processor::GossipSync<std::sync::Arc<lightning::routing::gossip::P2PGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::routing::utxo::AnyUtxoLookup, crate::lightning::util::logger::AnyLogger>>, std::sync::Arc<lightning_rapid_gossip_sync::RapidGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::util::logger::AnyLogger>>, std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::AnyLogger>>, crate::lightning::routing::utxo::AnyUtxoLookup, crate::lightning::util::logger::AnyLogger> {
		match self {
			GossipSync::P2P(orig_a) => lightning_background_processor::GossipSync::P2P(std::sync::Arc::clone(&orig_a.inner)),
			GossipSync::Rapid(orig_a) => lightning_background_processor::GossipSync::Rapid(std::sync::Arc::clone(&orig_a.inner)),
			GossipSync::None => lightning_background_processor::GossipSync::None,
		}
	}
}
