// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Logic to connect off-chain channel management with on-chain transaction monitoring.
//!
//! [`ChainMonitor`] is an implementation of [`chain::Watch`] used both to process blocks and to
//! update [`ChannelMonitor`]s accordingly. If any on-chain events need further processing, it will
//! make those available as [`MonitorEvent`]s to be consumed.
//!
//! [`ChainMonitor`] is parameterized by an optional chain source, which must implement the
//! [`chain::Filter`] trait. This provides a mechanism to signal new relevant outputs back to light
//! clients, such that transactions spending those outputs are included in block data.
//!
//! [`ChainMonitor`] may be used directly to monitor channels locally or as a part of a distributed
//! setup to monitor channels remotely. In the latter case, a custom [`chain::Watch`] implementation
//! would be responsible for routing each update to a remote server and for retrieving monitor
//! events. The remote server would make use of [`ChainMonitor`] for block processing and for
//! servicing [`ChannelMonitor`] updates from the client.

/// `Persist` defines behavior for persisting channel monitors: this could mean
/// writing once to disk, and/or uploading to one or more backup services.
///
/// Persistence can happen in one of two ways - synchronously completing before the trait method
/// calls return or asynchronously in the background.
///
/// # For those implementing synchronous persistence
///
///  * If persistence completes fully (including any relevant `fsync()` calls), the implementation
///    should return [`ChannelMonitorUpdateStatus::Completed`], indicating normal channel operation
///    should continue.
///
///  * If persistence fails for some reason, implementations should consider returning
///    [`ChannelMonitorUpdateStatus::InProgress`] and retry all pending persistence operations in
///    the background with [`ChainMonitor::list_pending_monitor_updates`] and
///    [`ChainMonitor::get_monitor`].
///
///    Each pending update must be individually marked as complete by calling
///    [`ChainMonitor::channel_monitor_updated`] with the corresponding update ID. Note that
///    persisting a full [`ChannelMonitor`] covers all prior updates, but each update ID still
///    needs to be marked complete separately.
///
///    If at some point no further progress can be made towards persisting the pending updates, the
///    node should simply shut down.
///
///  * If the persistence has failed and cannot be retried further (e.g. because of an outage),
///    [`ChannelMonitorUpdateStatus::UnrecoverableError`] can be used, though this will result in
///    an immediate panic and future operations in LDK generally failing.
///
/// # For those implementing asynchronous persistence
///
///  All calls should generally spawn a background task and immediately return
///  [`ChannelMonitorUpdateStatus::InProgress`]. Once the update completes,
///  [`ChainMonitor::channel_monitor_updated`] should be called with the corresponding
///  [`ChannelMonitor::get_latest_update_id`] or [`ChannelMonitorUpdate::update_id`].
///
///  Note that unlike the direct [`chain::Watch`] interface,
///  [`ChainMonitor::channel_monitor_updated`] must be called once for *each* update which occurs.
///
///  If at some point no further progress can be made towards persisting a pending update, the node
///  should simply shut down. Until then, the background task should either loop indefinitely, or
///  persistence should be regularly retried with [`ChainMonitor::list_pending_monitor_updates`]
///  and [`ChainMonitor::get_monitor`] (note that if a full monitor is persisted all pending
///  monitor updates may be marked completed).
///
/// # Using remote watchtowers
///
/// Watchtowers may be updated as a part of an implementation of this trait, utilizing the async
/// update process described above while the watchtower is being updated. The following methods are
/// provided for bulding transactions for a watchtower:
/// [`ChannelMonitor::initial_counterparty_commitment_tx`],
///
/// (documentation truncated - see the rust-lightning documentation)
///
/// (This is the interface implementations of Persist written against these bindings implement. An
/// implementation is wrapped in an [`AnyPersist`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyPersist`]). An implementation
/// must not, in turn, keep alive anything which holds the implementation - directly or through
/// other objects: neither would ever be freed, nor would anything either of them holds. An
/// implementation which needs such an object holds a weak reference (of its language) to the very
/// object the application keeps, or releases its reference at shutdown. See "Object lifetimes and
/// reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait Persist: Send + Sync {
	/// Persist a new channel's data in response to a [`chain::Watch::watch_channel`] call. This is
	/// called by [`ChannelManager`] for new channels, or may be called directly, e.g. on startup,
	/// with the `monitor_name` returned by [`ChannelMonitor::persistence_key`].
	///
	/// The data can be stored any way you want, so long as `monitor_name` is used to maintain a
	/// correct mapping with the stored channel data (i.e., calls to `update_persisted_channel` with
	/// the same `monitor_name` must be applied to or overwrite this data). Note that you **must**
	/// persist every new monitor to disk.
	///
	/// The [`ChannelMonitor::get_latest_update_id`] uniquely links this call to [`ChainMonitor::channel_monitor_updated`].
	/// For [`Persist::persist_new_channel`], it is only necessary to call [`ChainMonitor::channel_monitor_updated`]
	/// when you return [`ChannelMonitorUpdateStatus::InProgress`].
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn persist_new_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> crate::lightning::chain::ChannelMonitorUpdateStatus;
	/// Update one channel's data. The provided [`ChannelMonitor`] has already applied the given
	/// update.
	///
	/// Note that on every update, you **must** persist either the [`ChannelMonitorUpdate`] or the
	/// updated monitor itself to disk/backups. See the [`Persist`] trait documentation for more
	/// details.
	///
	/// During blockchain synchronization operations, and in some rare cases, this may be called with
	/// no [`ChannelMonitorUpdate`], in which case the full [`ChannelMonitor`] needs to be persisted.
	/// Note that after the full [`ChannelMonitor`] is persisted any previous
	/// [`ChannelMonitorUpdate`]s which were persisted should be discarded - they can no longer be
	/// applied to the persisted [`ChannelMonitor`] as they were already applied.
	///
	/// If an implementer chooses to persist the updates only, they need to make
	/// sure that all the updates are applied to the `ChannelMonitors` *before*
	/// the set of channel monitors is given to the `ChannelManager`
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn update_persisted_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName, monitor_update: Option<std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitorUpdate>>, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> crate::lightning::chain::ChannelMonitorUpdateStatus;
	/// Prevents the channel monitor from being loaded on startup.
	///
	/// Archiving the data in a backup location (rather than deleting it fully) is useful for
	/// hedging against data loss in case of unexpected failure.
	///
	/// Note that if a crash occurs during the archiving process, and its implementation is not
	/// atomic, a state may emerge with the archival operation only being partially complete. In
	/// that scenario, the monitor may still be loaded on startup pending successful completion of
	/// the archive process. Additionally, because the archive operation could be retried on
	/// restart, this method must in that case be idempotent, ensuring it can handle scenarios where
	/// the monitor already exists in the archive.
	fn archive_persisted_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName);
	/// Fetches the set of [`ChannelMonitorUpdate`]s, previously persisted with
	/// [`Self::update_persisted_channel`], which have completed.
	///
	/// Returning an update here is equivalent to calling
	/// [`ChainMonitor::channel_monitor_updated`]. Because of this, this method is defaulted and
	/// hidden in the docs.
	///
	/// (rust-lightning provides a default for this method: an implementation which does not
	/// need its own calls `persist_get_and_clear_completed_updates_default` with itself and its arguments.)
	fn get_and_clear_completed_updates(&self) -> Vec<crate::tuples::TupleChannelIdU64>;
}

/// A holder for a (possibly foreign-language) implementation of Persist, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct PersistAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Persist>,
}
impl lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner> for PersistAdapter {
	fn persist_new_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = self.inner.persist_new_channel(crate::lightning::util::persist::MonitorName::from_native(&monitor_name), std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(Clone::clone(monitor)) }));
		ret.into_native()
	}
	fn update_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor_update: Option<&lightning::chain::channelmonitor::ChannelMonitorUpdate>, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = self.inner.update_persisted_channel(crate::lightning::util::persist::MonitorName::from_native(&monitor_name), monitor_update.map(|inner_val| std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitorUpdate { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })), std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(Clone::clone(monitor)) }));
		ret.into_native()
	}
	fn archive_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName) {
		let mut ret = self.inner.archive_persisted_channel(crate::lightning::util::persist::MonitorName::from_native(&monitor_name));
		ret
	}
	fn get_and_clear_completed_updates(&self) -> Vec<(lightning::ln::types::ChannelId, u64)> {
		let mut ret = self.inner.get_and_clear_completed_updates();
		ret.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, tuple_conv_val.b) }).collect()
	}
}

/// The implementation of Persist an [`AnyPersist`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`Persist`] trait, called through its adapter.
/// This is what native code generic over a Persist is instantiated with (through the [`AnyPersist`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum PersistImpl {
	/// A [`crate::lightning::util::persist::MonitorUpdatingPersister`]
	MonitorUpdatingPersister(std::sync::Arc<crate::lightning::util::persist::MonitorUpdatingPersister>),
	/// A (possibly foreign-language) implementation of [`Persist`]
	Foreign(PersistAdapter),
}
impl lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner> for PersistImpl {
	#[inline]
	fn persist_new_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
		match self {
			PersistImpl::MonitorUpdatingPersister(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::persist_new_channel(&*this_impl.inner, monitor_name, monitor),
			PersistImpl::Foreign(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::persist_new_channel(this_impl, monitor_name, monitor),
		}
	}
	#[inline]
	fn update_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor_update: Option<&lightning::chain::channelmonitor::ChannelMonitorUpdate>, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
		match self {
			PersistImpl::MonitorUpdatingPersister(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::update_persisted_channel(&*this_impl.inner, monitor_name, monitor_update, monitor),
			PersistImpl::Foreign(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::update_persisted_channel(this_impl, monitor_name, monitor_update, monitor),
		}
	}
	#[inline]
	fn archive_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName) {
		match self {
			PersistImpl::MonitorUpdatingPersister(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::archive_persisted_channel(&*this_impl.inner, monitor_name),
			PersistImpl::Foreign(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::archive_persisted_channel(this_impl, monitor_name),
		}
	}
	#[inline]
	fn get_and_clear_completed_updates(&self) -> Vec<(lightning::ln::types::ChannelId, u64)> {
		match self {
			PersistImpl::MonitorUpdatingPersister(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::get_and_clear_completed_updates(&*this_impl.inner),
			PersistImpl::Foreign(this_impl) => lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::get_and_clear_completed_updates(this_impl),
		}
	}
}

/// Some implementation of Persist: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`MonitorUpdatingPersister`]) return this from
/// their `as_persist` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`Persist`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyPersist` keeps the implementation it holds alive, and so does whatever it is passed to,
/// for as long as that holds it: the application may release the `AnyPersist` itself right after
/// passing it on. An implementation must not store an `AnyPersist` of itself, nor anything else
/// which holds it - directly or through other objects: neither would ever be freed. Make the
/// `AnyPersist` where it is passed instead. An implementation which needs an object it was given to
/// holds a weak reference (of its language) to the very object the application keeps, or releases
/// its reference at shutdown. See "Object lifetimes and reference cycles" in the documentation of
/// these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyPersist {
	/// The implementation held
	pub(crate) inner: PersistImpl,
}
impl core::ops::Deref for AnyPersist {
	type Target = PersistImpl;
	fn deref(&self) -> &PersistImpl { &self.inner }
}
impl lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner> for AnyPersist {
	#[inline]
	fn persist_new_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
		lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::persist_new_channel(&self.inner, monitor_name, monitor)
	}
	#[inline]
	fn update_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor_update: Option<&lightning::chain::channelmonitor::ChannelMonitorUpdate>, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
		lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::update_persisted_channel(&self.inner, monitor_name, monitor_update, monitor)
	}
	#[inline]
	fn archive_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName) {
		lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::archive_persisted_channel(&self.inner, monitor_name)
	}
	#[inline]
	fn get_and_clear_completed_updates(&self) -> Vec<(lightning::ln::types::ChannelId, u64)> {
		lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::get_and_clear_completed_updates(&self.inner)
	}
}
#[uniffi::export]
impl AnyPersist {
	/// Wraps an implementation of the [`Persist`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyPersist` keeps `implementation` alive, and so does whatever it is passed to,
	/// for as long as that holds it. Do not store it in `implementation` itself, which would then never
	/// be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn Persist>) -> Self {
		Self { inner: PersistImpl::Foreign(PersistAdapter { inner: implementation }) }
	}
	/// Persist a new channel's data in response to a [`chain::Watch::watch_channel`] call. This is
	/// called by [`ChannelManager`] for new channels, or may be called directly, e.g. on startup,
	/// with the `monitor_name` returned by [`ChannelMonitor::persistence_key`].
	///
	/// The data can be stored any way you want, so long as `monitor_name` is used to maintain a
	/// correct mapping with the stored channel data (i.e., calls to `update_persisted_channel` with
	/// the same `monitor_name` must be applied to or overwrite this data). Note that you **must**
	/// persist every new monitor to disk.
	///
	/// The [`ChannelMonitor::get_latest_update_id`] uniquely links this call to [`ChainMonitor::channel_monitor_updated`].
	/// For [`Persist::persist_new_channel`], it is only necessary to call [`ChainMonitor::channel_monitor_updated`]
	/// when you return [`ChannelMonitorUpdateStatus::InProgress`].
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn persist_new_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> crate::lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::persist_new_channel(&self.inner, monitor_name.into_native(), &*monitor.inner);
		crate::lightning::chain::ChannelMonitorUpdateStatus::from_native(&ret)
	}
	/// Update one channel's data. The provided [`ChannelMonitor`] has already applied the given
	/// update.
	///
	/// Note that on every update, you **must** persist either the [`ChannelMonitorUpdate`] or the
	/// updated monitor itself to disk/backups. See the [`Persist`] trait documentation for more
	/// details.
	///
	/// During blockchain synchronization operations, and in some rare cases, this may be called with
	/// no [`ChannelMonitorUpdate`], in which case the full [`ChannelMonitor`] needs to be persisted.
	/// Note that after the full [`ChannelMonitor`] is persisted any previous
	/// [`ChannelMonitorUpdate`]s which were persisted should be discarded - they can no longer be
	/// applied to the persisted [`ChannelMonitor`] as they were already applied.
	///
	/// If an implementer chooses to persist the updates only, they need to make
	/// sure that all the updates are applied to the `ChannelMonitors` *before*
	/// the set of channel monitors is given to the `ChannelManager`
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn update_persisted_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName, monitor_update: Option<std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitorUpdate>>, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> crate::lightning::chain::ChannelMonitorUpdateStatus {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::update_persisted_channel(&self.inner, monitor_name.into_native(), monitor_update.as_ref().map(|inner_arg| Clone::clone(&*inner_arg.inner.read().unwrap())).as_ref(), &*monitor.inner);
		crate::lightning::chain::ChannelMonitorUpdateStatus::from_native(&ret)
	}
	/// Prevents the channel monitor from being loaded on startup.
	///
	/// Archiving the data in a backup location (rather than deleting it fully) is useful for
	/// hedging against data loss in case of unexpected failure.
	///
	/// Note that if a crash occurs during the archiving process, and its implementation is not
	/// atomic, a state may emerge with the archival operation only being partially complete. In
	/// that scenario, the monitor may still be loaded on startup pending successful completion of
	/// the archive process. Additionally, because the archive operation could be retried on
	/// restart, this method must in that case be idempotent, ensuring it can handle scenarios where
	/// the monitor already exists in the archive.
	pub fn archive_persisted_channel(&self, monitor_name: crate::lightning::util::persist::MonitorName) {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::archive_persisted_channel(&self.inner, monitor_name.into_native());
		ret
	}
	/// Fetches the set of [`ChannelMonitorUpdate`]s, previously persisted with
	/// [`Self::update_persisted_channel`], which have completed.
	///
	/// Returning an update here is equivalent to calling
	/// [`ChainMonitor::channel_monitor_updated`]. Because of this, this method is defaulted and
	/// hidden in the docs.
	pub fn get_and_clear_completed_updates(&self) -> Vec<crate::tuples::TupleChannelIdU64> {
		let mut ret = lightning::chain::chainmonitor::Persist::<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>::get_and_clear_completed_updates(&self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleChannelIdU64 { a: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, } }).collect()
	}
}

/// rust-lightning's default implementation of `Persist::get_and_clear_completed_updates`, for implementations of Persist which
/// do not need their own: it runs the native default against `this` (whatever other methods
/// of the trait the default calls reach `this` as usual, while its own `get_and_clear_completed_updates` is not called).
///
/// Fetches the set of [`ChannelMonitorUpdate`]s, previously persisted with
/// [`Self::update_persisted_channel`], which have completed.
///
/// Returning an update here is equivalent to calling
/// [`ChainMonitor::channel_monitor_updated`]. Because of this, this method is defaulted and
/// hidden in the docs.
#[uniffi::export]
pub fn persist_get_and_clear_completed_updates_default(this: std::sync::Arc<dyn Persist>) -> Vec<crate::tuples::TupleChannelIdU64> {
	// Implements the native trait (and its supertraits) by forwarding everything but
	// `get_and_clear_completed_updates` to `this`, leaving that one method to the native default
	#[derive(Clone)]
	struct DefaultOnly(PersistAdapter);
	impl lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner> for DefaultOnly {
		fn persist_new_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
			<PersistAdapter as lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>>::persist_new_channel(&self.0, monitor_name, monitor)
		}
		fn update_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName, monitor_update: Option<&lightning::chain::channelmonitor::ChannelMonitorUpdate>, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>) -> lightning::chain::ChannelMonitorUpdateStatus {
			<PersistAdapter as lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>>::update_persisted_channel(&self.0, monitor_name, monitor_update, monitor)
		}
		fn archive_persisted_channel(&self, monitor_name: lightning::util::persist::MonitorName) {
			<PersistAdapter as lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>>::archive_persisted_channel(&self.0, monitor_name)
		}
	}
	let mut default_only = DefaultOnly(PersistAdapter { inner: this });
	let mut ret = <DefaultOnly as lightning::chain::chainmonitor::Persist<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner>>::get_and_clear_completed_updates(&default_only);
	ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleChannelIdU64 { a: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(orig_a) }), b: orig_b, } }).collect()
}

/// A read-only reference to a current ChannelMonitor.
///
/// Note that this holds a mutex in [`ChainMonitor`] and may block other events until it is
/// released.
///
/// Like the native guard, which dereferences to it, this object lends out the ChannelMonitor it
/// stands for: the methods which that type has natively for a `&self` are methods of this
/// object, too.
///
/// This object holds no lock: every call on it takes the lock (via the native
/// `ChainMonitor::get_monitor`) for the duration of that call alone. Consecutive calls are thus not
/// a consistent snapshot - the ChainMonitor may change between them.
///
/// Each call runs `ChainMonitor::get_monitor` again with the arguments this object was created with. If
/// that no longer returns a LockedChannelMonitor for them (as it did when this object was created), the
/// call panics: nothing is ever answered from an earlier state.
#[derive(uniffi::Object)]
pub struct LockedChannelMonitor {
	/// The object whose `get_monitor` guard each call acquires
	pub(crate) parent: std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>,
	/// The arguments `get_monitor` is called with to do so
	pub(crate) lock_args: (lightning::ln::types::ChannelId,),
}
#[uniffi::export]
impl LockedChannelMonitor {
	/// The `ChannelMonitor<ChannelSigner>` which this LockedChannelMonitor dereferences to (the native type's `Deref`
	/// implementation).
	///
	/// The returned value is a copy: changing it does not change this LockedChannelMonitor.
	pub fn as_channel_monitor(&self) -> std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = <lightning::chain::chainmonitor::LockedChannelMonitor<'_, crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner> as core::ops::Deref>::deref(&this_guard);
		std::sync::Arc::new(crate::lightning::chain::channelmonitor::ChannelMonitor { inner: std::sync::Arc::new(Clone::clone(ret)) })
	}
	/// Returns a unique id for persisting the [`ChannelMonitor`], which is used as a key in a
	/// key-value store.
	///
	/// Note: Previously, the funding outpoint was used in the [`Persist`] trait. However, since the
	/// outpoint may change during splicing, this method is used to obtain a unique key instead. For
	/// v1 channels, the funding outpoint is still used for backwards compatibility, whereas v2
	/// channels use the channel id since it is fixed.
	///
	/// [`Persist`]: crate::chain::chainmonitor::Persist
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn persistence_key(&self) -> crate::lightning::util::persist::MonitorName {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.persistence_key();
		crate::lightning::util::persist::MonitorName::from_native(&ret)
	}
	/// Updates a ChannelMonitor on the basis of some new information provided by the Channel
	/// itself.
	///
	/// panics if the given update is not the next update by update_id.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn update_monitor(&self, updates: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitorUpdate>, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Result<(), crate::UnitError> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.update_monitor(&*updates.inner.read().unwrap(), &(Clone::clone(&*broadcaster)), &(Clone::clone(&*fee_estimator)), &(Clone::clone(&*logger)));
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Gets the update_id from the latest ChannelMonitorUpdate which was applied to this
	/// ChannelMonitor.
	///
	/// Note that for channels closed prior to LDK 0.1, this may return [`u64::MAX`].
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_latest_update_id(&self) -> u64 {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_latest_update_id();
		ret
	}
	/// Gets the funding transaction outpoint of the channel this ChannelMonitor is monitoring for.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_funding_txo(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_funding_txo();
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the funding script of the channel this ChannelMonitor is monitoring for.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_funding_script(&self) -> bitcoin::script::ScriptBuf {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_funding_script();
		ret
	}
	/// Gets the channel_id of the channel this ChannelMonitor is monitoring for.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.channel_id();
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the channel type of the corresponding channel.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn channel_type_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.channel_type_features();
		std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets a list of txids, with their output scripts (in the order they appear in the
	/// transaction), which we must learn about spends of via block_connected().
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_outputs_to_watch(&self) -> Vec<crate::tuples::TupleTxidVecTupleU32ScriptBuf> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_outputs_to_watch();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleTxidVecTupleU32ScriptBuf { a: orig_a, b: orig_b.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleU32ScriptBuf { a: orig_a, b: orig_b, } }).collect(), } }).collect()
	}
	/// Loads the funding txo and outputs to watch into the given `chain::Filter` by repeatedly
	/// calling `chain::Filter::register_output` and `chain::Filter::register_tx` until all
	/// registrable outputs have been registered. Watched outputs whose index cannot be
	/// represented in an [`OutPoint`] are skipped.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn load_outputs_to_watch(&self, filter: std::sync::Arc<crate::lightning::chain::AnyFilter>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.load_outputs_to_watch(&(Clone::clone(&*filter)), &(Clone::clone(&*logger)));
		ret
	}
	/// Get the list of HTLCs who's status has been updated on chain. This should be called by
	/// ChannelManager via [`chain::Watch::release_pending_monitor_events`].
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_and_clear_pending_monitor_events(&self) -> Vec<std::sync::Arc<crate::lightning::chain::channelmonitor::MonitorEvent>> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_and_clear_pending_monitor_events();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::chain::channelmonitor::MonitorEvent { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Processes [`SpendableOutputs`] events produced from each [`ChannelMonitor`] upon maturity.
	///
	/// For channels featuring anchor outputs, this method will also process [`BumpTransaction`]
	/// events produced from each [`ChannelMonitor`] while there is a balance to claim onchain
	/// within each channel. As the confirmation of a commitment transaction may be critical to the
	/// safety of funds, we recommend invoking this every 30 seconds, or lower if running in an
	/// environment with spotty connections, like on mobile.
	///
	/// An [`EventHandler`] may safely call back to the provider, though this shouldn't be needed in
	/// order to handle these events.
	///
	/// Will return a [`ReplayEvent`] error if event handling failed and should eventually be retried.
	///
	/// [`SpendableOutputs`]: crate::events::Event::SpendableOutputs
	/// [`BumpTransaction`]: crate::events::Event::BumpTransaction
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn process_pending_events(&self, handler: std::sync::Arc<crate::lightning::events::AnyEventHandler>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Result<(), crate::lightning::events::ReplayEvent> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.process_pending_events(&(Clone::clone(&*handler)), &(Clone::clone(&*logger)));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::events::ReplayEvent::from_native(&e)),
		}
	}
	/// Gets the counterparty's initial commitment transaction. The returned commitment
	/// transaction is unsigned. This is intended to be called during the initial persistence of
	/// the monitor (inside an implementation of [`Persist::persist_new_channel`]), to allow for
	/// watchtowers in the persistence pipeline to have enough data to form justice transactions.
	///
	/// This is similar to [`Self::counterparty_commitment_txs_from_update`], except
	/// that for the initial commitment transaction, we don't have a corresponding update.
	///
	/// This will only return `Some` for channel monitors that have been created after upgrading
	/// to LDK 0.0.117+.
	///
	/// [`Persist::persist_new_channel`]: crate::chain::chainmonitor::Persist::persist_new_channel
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn initial_counterparty_commitment_tx(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction>> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.initial_counterparty_commitment_tx();
		ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(inner_ret)) }))
	}
	/// Gets all of the counterparty commitment transactions provided by the given update. This
	/// may be empty if the update doesn't include any new counterparty commitments. Returned
	/// commitment transactions are unsigned.
	///
	/// This is provided so that watchtower clients in the persistence pipeline are able to build
	/// justice transactions for each counterparty commitment upon each update. It's intended to be
	/// used within an implementation of [`Persist::update_persisted_channel`], which is provided
	/// with a monitor and an update. Once revoked, signing a justice transaction can be done using
	/// [`Self::sign_to_local_justice_tx`].
	///
	/// It is expected that a watchtower client may use this method to retrieve the latest counterparty
	/// commitment transaction(s), and then hold the necessary data until a later update in which
	/// the monitor has been updated with the corresponding revocation data, at which point the
	/// monitor can sign the justice transaction.
	///
	/// This will only return a non-empty list for monitor updates that have been created after
	/// upgrading to LDK 0.0.117+. Note that no restriction lies on the monitors themselves, which
	/// may have been created prior to upgrading.
	///
	/// [`Persist::update_persisted_channel`]: crate::chain::chainmonitor::Persist::update_persisted_channel
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn counterparty_commitment_txs_from_update(&self, update: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitorUpdate>) -> Vec<std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction>> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.counterparty_commitment_txs_from_update(&*update.inner.read().unwrap());
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(inner_ret)) })).collect()
	}
	/// Wrapper around [`EcdsaChannelSigner::sign_justice_revoked_output`] to make
	/// signing the justice transaction easier for implementors of
	/// [`chain::chainmonitor::Persist`]. On success this method returns the provided transaction
	/// signing the input at `input_idx`. This method will only produce a valid signature for
	/// a transaction spending the `to_local` output of a commitment transaction, i.e. this cannot
	/// be used for revoked HTLC outputs.
	///
	/// `Value` is the value of the output being spent by the input at `input_idx`, committed
	/// in the BIP 143 signature.
	///
	/// This method will only succeed if this monitor has received the revocation secret for the
	/// provided `commitment_number`. If a commitment number is provided that does not correspond
	/// to the commitment transaction being revoked, this will return a signed transaction, but
	/// the signature will not be valid.
	///
	/// Note that due to splicing, this can also return an `Err` when the counterparty commitment
	/// this transaction is attempting to claim is no longer valid because the corresponding funding
	/// transaction was spliced.
	///
	/// [`EcdsaChannelSigner::sign_justice_revoked_output`]: crate::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_output
	/// [`Persist`]: crate::chain::chainmonitor::Persist
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn sign_to_local_justice_tx(&self, justice_tx: bitcoin::transaction::Transaction, input_idx: u64, value: u64, commitment_number: u64) -> Result<bitcoin::transaction::Transaction, crate::UnitError> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.sign_to_local_justice_tx(justice_tx, input_idx as usize, value, commitment_number);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Gets the `node_id` of the counterparty for this channel.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_counterparty_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_counterparty_node_id();
		ret
	}
	/// You may use this to broadcast the latest local commitment transaction, either because
	/// a monitor update failed or because we've fallen behind (i.e. we've received proof that our
	/// counterparty side knows a revocation secret we gave them that they shouldn't know).
	///
	/// Broadcasting these transactions in this manner is UNSAFE, as they allow counterparty
	/// side to punish you. Nevertheless you may want to broadcast them if counterparty doesn't
	/// close channel with their commitment transaction after a substantial amount of time. Best
	/// may be to contact the other node operator out-of-band to coordinate other options available
	/// to you.
	///
	/// Note: For channels using manual funding broadcast (see
	/// [`crate::ln::channelmanager::ChannelManager::funding_transaction_generated_manual_broadcast`]),
	/// automatic broadcasts are suppressed until the funding transaction has been observed on-chain.
	/// Calling this method overrides that suppression and queues the latest holder commitment
	/// transaction for broadcast even if the funding has not yet been seen on-chain. This may result
	/// in unconfirmable transactions being broadcast or [`Event::BumpTransaction`] notifications for
	/// transactions that cannot be confirmed until the funding transaction is visible.
	///
	/// [`Event::BumpTransaction`]: crate::events::Event::BumpTransaction
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn broadcast_latest_holder_commitment_txn(&self, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.broadcast_latest_holder_commitment_txn(&(Clone::clone(&*broadcaster)), &(Clone::clone(&*fee_estimator)), &(Clone::clone(&*logger)));
		ret
	}
	/// Processes transactions in a newly connected block, which may result in any of the following:
	/// - update the monitor's state against resolved HTLCs
	/// - punish the counterparty in the case of seeing a revoked commitment transaction
	/// - force close the channel and claim/timeout incoming/outgoing HTLCs if near expiration
	/// - detect settled outputs for later spending
	/// - schedule and bump any in-flight claims
	///
	/// Returns any new outputs to watch from `txdata`; after called, these are also included in
	/// [`get_outputs_to_watch`].
	///
	/// [`get_outputs_to_watch`]: #method.get_outputs_to_watch
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn block_connected(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Vec<crate::tuples::TupleTxidVecTupleU32TxOut> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.block_connected(&header, &txdata.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a as usize, tuple_conv_val.b) }).collect::<Vec<_>>().iter().map(|inner_tuple| (Clone::clone(&inner_tuple.0), &inner_tuple.1)).collect::<Vec<_>>()[..], height, Clone::clone(&*broadcaster), Clone::clone(&*fee_estimator), &(Clone::clone(&*logger)));
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleTxidVecTupleU32TxOut { a: orig_a, b: orig_b.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleU32TxOut { a: orig_a, b: orig_b, } }).collect(), } }).collect()
	}
	/// Determines if the disconnected block contained any transactions of interest and updates
	/// appropriately.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn blocks_disconnected(&self, fork_point: std::sync::Arc<crate::lightning::chain::BlockLocator>, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.blocks_disconnected({ let inner_lock = fork_point.inner.read().unwrap(); Clone::clone(&*inner_lock) }, Clone::clone(&*broadcaster), Clone::clone(&*fee_estimator), &(Clone::clone(&*logger)));
		ret
	}
	/// Processes transactions confirmed in a block with the given header and height, returning new
	/// outputs to watch. See [`block_connected`] for details.
	///
	/// Used instead of [`block_connected`] by clients that are notified of transactions rather than
	/// blocks. See [`chain::Confirm`] for calling expectations.
	///
	/// [`block_connected`]: Self::block_connected
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn transactions_confirmed(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Vec<crate::tuples::TupleTxidVecTupleU32TxOut> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.transactions_confirmed(&header, &txdata.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a as usize, tuple_conv_val.b) }).collect::<Vec<_>>().iter().map(|inner_tuple| (Clone::clone(&inner_tuple.0), &inner_tuple.1)).collect::<Vec<_>>()[..], height, Clone::clone(&*broadcaster), Clone::clone(&*fee_estimator), &(Clone::clone(&*logger)));
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleTxidVecTupleU32TxOut { a: orig_a, b: orig_b.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleU32TxOut { a: orig_a, b: orig_b, } }).collect(), } }).collect()
	}
	/// Processes a transaction that was reorganized out of the chain.
	///
	/// Used instead of [`blocks_disconnected`] by clients that are notified of transactions rather
	/// than blocks. See [`chain::Confirm`] for calling expectations.
	///
	/// [`blocks_disconnected`]: Self::blocks_disconnected
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn transaction_unconfirmed(&self, txid: bitcoin::hash_types::Txid, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.transaction_unconfirmed(&txid, Clone::clone(&*broadcaster), Clone::clone(&*fee_estimator), &(Clone::clone(&*logger)));
		ret
	}
	/// Updates the monitor with the current best chain tip, returning new outputs to watch. See
	/// [`block_connected`] for details.
	///
	/// Used instead of [`block_connected`] by clients that are notified of transactions rather than
	/// blocks. See [`chain::Confirm`] for calling expectations.
	///
	/// [`block_connected`]: Self::block_connected
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn best_block_updated(&self, header: bitcoin::block::Header, height: u32, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Vec<crate::tuples::TupleTxidVecTupleU32TxOut> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.best_block_updated(&header, height, Clone::clone(&*broadcaster), Clone::clone(&*fee_estimator), &(Clone::clone(&*logger)));
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleTxidVecTupleU32TxOut { a: orig_a, b: orig_b.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleU32TxOut { a: orig_a, b: orig_b, } }).collect(), } }).collect()
	}
	/// Returns the set of txids that should be monitored for re-organization out of the chain.
	///
	/// Note that any channels which reached initial confirmation prior to LDK 0.3 will not
	/// include every relevant txid here, and any txids which the [`ChannelManager`] lists in
	/// its [`Confirm::get_relevant_txids`] implementation must be included implicitly for such
	/// channels.
	///
	/// This is equivalent to the [`Confirm::get_relevant_txids`] method.
	///
	/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
	/// [`Confirm::get_relevant_txids`]: crate::chain::Confirm::get_relevant_txids
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_relevant_txids(&self) -> Vec<crate::tuples::TupleTxidU32OptionBlockHash> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_relevant_txids();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b, orig_c) = inner_ret; crate::tuples::TupleTxidU32OptionBlockHash { a: orig_a, b: orig_b, c: orig_c.map(|inner_ret| inner_ret), } }).collect()
	}
	/// Gets the latest best block which was connected either via the [`chain::Listen`] or
	/// [`chain::Confirm`] interfaces.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn current_best_block(&self) -> std::sync::Arc<crate::lightning::chain::BlockLocator> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.current_best_block();
		std::sync::Arc::new(crate::lightning::chain::BlockLocator { inner: std::sync::RwLock::new(ret) })
	}
	/// Triggers rebroadcasts/fee-bumps of pending claims from a force-closed channel. This is
	/// crucial in preventing certain classes of pinning attacks, detecting substantial mempool
	/// feerate changes between blocks, and ensuring reliability if broadcasting fails. We recommend
	/// invoking this every 30 seconds, or lower if running in an environment with spotty
	/// connections, like on mobile.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn rebroadcast_pending_claims(&self, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.rebroadcast_pending_claims(Clone::clone(&*broadcaster), Clone::clone(&*fee_estimator), &(Clone::clone(&*logger)));
		ret
	}
	/// Returns true if the monitor has pending claim requests that are not fully confirmed yet.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn has_pending_claims(&self) -> bool {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.has_pending_claims();
		ret
	}
	/// Triggers rebroadcasts of pending claims from a force-closed channel after a transaction
	/// signature generation failure.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn signer_unblocked(&self, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, fee_estimator: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.signer_unblocked(Clone::clone(&*broadcaster), Clone::clone(&*fee_estimator), &(Clone::clone(&*logger)));
		ret
	}
	/// Returns the descriptors for relevant outputs (i.e., those that we can spend) within the
	/// transaction if they exist and the transaction has at least [`ANTI_REORG_DELAY`]
	/// confirmations. For [`SpendableOutputDescriptor::DelayedPaymentOutput`] descriptors to be
	/// returned, the transaction must have at least `max(ANTI_REORG_DELAY, to_self_delay)`
	/// confirmations.
	///
	/// Descriptors returned by this method are primarily exposed via [`Event::SpendableOutputs`]
	/// once they are no longer under reorg risk. This method serves as a way to retrieve these
	/// descriptors at a later time, either for historical purposes, or to replay any
	/// missed/unhandled descriptors. For the purpose of gathering historical records, if the
	/// channel close has fully resolved (i.e., [`ChannelMonitor::get_claimable_balances`] returns
	/// an empty set), you can retrieve all spendable outputs by providing all descendant spending
	/// transactions starting from the channel's funding transaction and going down three levels.
	///
	/// `tx` is a transaction we'll scan the outputs of. Any transaction can be provided. If any
	/// outputs which can be spent by us are found, at least one descriptor is returned.
	///
	/// `confirmation_height` must be the height of the block in which `tx` was included in.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_spendable_outputs(&self, tx: bitcoin::transaction::Transaction, confirmation_height: u32) -> Vec<crate::lightning::sign::SpendableOutputDescriptor> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_spendable_outputs(&tx, confirmation_height);
		ret.into_iter().map(|inner_ret| crate::lightning::sign::SpendableOutputDescriptor::from_native(&inner_ret)).collect()
	}
	/// Checks if the monitor is fully resolved. Resolved monitor is one that has claimed all of
	/// its outputs and balances (i.e. [`Self::get_claimable_balances`] returns an empty set) and
	/// which does not have any payment preimages for HTLCs which are still pending on other
	/// channels.
	///
	/// Additionally may update state to track when the balances set became empty.
	///
	/// This function returns a tuple of two booleans, the first indicating whether the monitor is
	/// fully resolved, and the second whether the monitor needs persistence to ensure it is
	/// reliably marked as resolved within [`ARCHIVAL_DELAY_BLOCKS`] blocks.
	///
	/// The first boolean is true only if [`Self::get_claimable_balances`] has been empty for at
	/// least [`ARCHIVAL_DELAY_BLOCKS`] blocks as an additional protection against any bugs
	/// resulting in spuriously empty balance sets.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn check_and_update_full_resolution_status(&self, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> crate::tuples::TupleBoolBool {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.check_and_update_full_resolution_status(&(Clone::clone(&*logger)));
		{ let (orig_a, orig_b) = ret; crate::tuples::TupleBoolBool { a: orig_a, b: orig_b, } }
	}
	/// Gets the balances in this channel which are either claimable by us if we were to
	/// force-close the channel now or which are claimable on-chain (possibly awaiting
	/// confirmation).
	///
	/// Any balances in the channel which are available on-chain (excluding on-chain fees) are
	/// included here until an [`Event::SpendableOutputs`] event has been generated for the
	/// balance, or until our counterparty has claimed the balance and accrued several
	/// confirmations on the claim transaction.
	///
	/// Note that for `ChannelMonitors` which track a channel which went on-chain with versions of
	/// LDK prior to 0.0.111, not all or excess balances may be included.
	///
	/// See [`Balance`] for additional details on the types of claimable balances which
	/// may be returned here and their meanings.
	///
	/// (A method of `ChannelMonitor`, which this LockedChannelMonitor dereferences to.)
	pub fn get_claimable_balances(&self) -> Vec<crate::lightning::chain::channelmonitor::Balance> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		let mut ret = this_guard.get_claimable_balances();
		ret.into_iter().map(|inner_ret| crate::lightning::chain::channelmonitor::Balance::from_native(&inner_ret)).collect()
	}
	/// Serialize the ChannelMonitor this LockedChannelMonitor dereferences to into a byte array, exactly as
	/// ChannelMonitor::write does
	pub fn write(&self) -> Vec<u8> {
		let this_guard = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.parent, Clone::clone(&self.lock_args.0)).ok().expect("LockedChannelMonitor is gone: ChainMonitor::get_monitor no longer returns it for the arguments this view was created with");
		lightning::util::ser::Writeable::encode(<lightning::chain::chainmonitor::LockedChannelMonitor<'_, crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner> as core::ops::Deref>::deref(&this_guard))
	}
}

/// An implementation of [`chain::Watch`] for monitoring channels.
///
/// Connected and disconnected blocks must be provided to `ChainMonitor` as documented by
/// [`chain::Watch`]. May be used in conjunction with [`ChannelManager`] to monitor channels locally
/// or used independently to monitor channels remotely. See the [module-level documentation] for
/// details.
///
/// Note that `ChainMonitor` should regularly trigger rebroadcasts/fee bumps of pending claims from
/// a force-closed channel. This is crucial in preventing certain classes of pinning attacks,
/// detecting substantial mempool feerate changes between blocks, and ensuring reliability if
/// broadcasting fails. We recommend invoking this every 30 seconds, or lower if running in an
/// environment with spotty connections, like on mobile.
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
/// [module-level documentation]: crate::chain::chainmonitor
/// [`rebroadcast_pending_claims`]: Self::rebroadcast_pending_claims
///
/// A ChainMonitor keeps the trait implementations it is given alive for as long as it holds them.
/// An implementation given to a ChainMonitor must not, in turn, keep that ChainMonitor alive -
/// directly or through other objects: neither would ever be freed. An implementation which needs
/// the ChainMonitor holds a weak reference (of its language) to the very object the application
/// keeps, or releases its reference at shutdown. See "Object lifetimes and reference cycles" in the
/// documentation of these bindings.
#[derive(uniffi::Object)]
pub struct ChainMonitor {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>,
}
#[uniffi::export]
impl ChainMonitor {
	/// Creates a new `ChainMonitor` used to watch on-chain activity pertaining to channels.
	///
	/// When an optional chain source implementing [`chain::Filter`] is provided, the chain monitor
	/// will call back to it indicating transactions and outputs of interest. This allows clients to
	/// pre-filter blocks or only fetch blocks matching a compact filter. Otherwise, clients may
	/// always need to fetch full blocks absent another means for determining which blocks contain
	/// transactions relevant to the watched channels.
	///
	/// # Note
	/// `our_peerstorage_encryption_key` must be obtained from [`NodeSigner::get_peer_storage_key`].
	/// This key is used to encrypt peer storage backups.
	///
	/// **Important**: This key should not be set arbitrarily or changed after initialization. The same key
	/// is obtained by the [`ChannelManager`] through [`NodeSigner`] to decrypt peer backups.
	/// Using an inconsistent or incorrect key will result in the inability to decrypt previously encrypted backups.
	///
	/// When `deferred` is `true`, [`chain::Watch::watch_channel`] and
	/// [`chain::Watch::update_channel`] calls are not executed immediately. Instead, they are
	/// queued internally and must be flushed by the caller via [`Self::flush`]. Use
	/// [`Self::pending_operation_count`] to check how many operations are queued, then call
	/// [`Self::flush`] to process them. This allows the caller to ensure that the
	///
	/// (documentation truncated - see the rust-lightning documentation)
	///
	/// The returned ChainMonitor keeps the implementations passed as `chain_source`, `broadcaster`,
	/// `logger`, `feeest`, `persister` and `_entropy_source` alive for as long as it holds them.
	#[uniffi::constructor]
	pub fn new(chain_source: Option<std::sync::Arc<crate::lightning::chain::AnyFilter>>, broadcaster: std::sync::Arc<crate::lightning::chain::chaininterface::AnyBroadcasterInterface>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>, feeest: std::sync::Arc<crate::lightning::chain::chaininterface::AnyFeeEstimator>, persister: std::sync::Arc<crate::lightning::chain::chainmonitor::AnyPersist>, _entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>, _our_peerstorage_encryption_key: std::sync::Arc<crate::lightning::sign::PeerStorageKey>, deferred: bool) -> Self {
		let mut ret = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::new(chain_source.map(|inner_arg| Clone::clone(&*inner_arg)), Clone::clone(&*broadcaster), Clone::clone(&*logger), Clone::clone(&*feeest), Clone::clone(&*persister), Clone::clone(&*_entropy_source), { let inner_lock = _our_peerstorage_encryption_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, deferred);
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Gets the balances in the contained [`ChannelMonitor`]s which are claimable on-chain or
	/// claims which are awaiting confirmation.
	///
	/// Includes the balances from each [`ChannelMonitor`] *except* those included in
	/// `ignored_channels`.
	///
	/// See [`ChannelMonitor::get_claimable_balances`] for more details on the exact criteria for
	/// inclusion in the return value.
	pub fn get_claimable_balances(&self, ignored_channels: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>) -> Vec<crate::lightning::chain::channelmonitor::Balance> {
		let mut ret = self.inner.get_claimable_balances(&ignored_channels.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect::<Vec<_>>().iter().collect::<Vec<_>>()[..]);
		ret.into_iter().map(|inner_ret| crate::lightning::chain::channelmonitor::Balance::from_native(&inner_ret)).collect()
	}
	/// Lists the channel ID of each [`ChannelMonitor`] being monitored.
	///
	/// Note that [`ChannelMonitor`]s are not removed when a channel is closed as they are always
	/// monitoring for on-chain state resolutions.
	pub fn list_monitors(&self) -> Vec<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		let mut ret = self.inner.list_monitors();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Lists the pending updates for each [`ChannelMonitor`] (by `ChannelId` being monitored).
	/// Each `Vec<u64>` contains `update_id`s from [`ChannelMonitor::get_latest_update_id`] for updates
	/// that have not yet been fully persisted. Note that if a full monitor is persisted all the pending
	/// monitor updates must be individually marked completed by calling [`ChainMonitor::channel_monitor_updated`].
	pub fn list_pending_monitor_updates(&self) -> Vec<crate::tuples::TupleChannelIdVecU64> {
		let mut ret = self.inner.list_pending_monitor_updates();
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleChannelIdVecU64 { a: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(orig_a) }), b: orig_b.into_iter().map(|inner_ret| inner_ret).collect(), } }).collect()
	}
	/// Indicates the persistence of a [`ChannelMonitor`] has completed after
	/// [`ChannelMonitorUpdateStatus::InProgress`] was returned from an update operation.
	///
	/// Thus, the anticipated use is, at a high level:
	///  1) This [`ChainMonitor`] calls [`Persist::update_persisted_channel`] which stores the
	///     update to disk and begins updating any remote (e.g. watchtower/backup) copies,
	///     returning [`ChannelMonitorUpdateStatus::InProgress`],
	///  2) once all remote copies are updated, you call this function with [`ChannelMonitor::get_latest_update_id`]
	///     or [`ChannelMonitorUpdate::update_id`] as the `completed_update_id`, and once all pending
	///     updates have completed the channel will be re-enabled.
	///
	/// It is only necessary to call [`ChainMonitor::channel_monitor_updated`] when you return [`ChannelMonitorUpdateStatus::InProgress`]
	/// from [`Persist`] and either:
	///   1. A new [`ChannelMonitor`] was added in [`Persist::persist_new_channel`], or
	///   2. A [`ChannelMonitorUpdate`] was provided as part of [`Persist::update_persisted_channel`].
	/// Note that we don't care about calls to [`Persist::update_persisted_channel`] where no
	/// [`ChannelMonitorUpdate`] was provided.
	///
	/// Returns an [`APIError::APIMisuseError`] if `channel_id` does not match any currently
	/// registered [`ChannelMonitor`]s.
	pub fn channel_monitor_updated(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, completed_update_id: u64) -> Result<(), crate::lightning::util::errors::APIError> {
		let mut ret = self.inner.channel_monitor_updated({ let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, completed_update_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::util::errors::APIError::from_native(&e)),
		}
	}
	/// Gets a [`Future`] that completes when an event is available either via
	/// [`chain::Watch::release_pending_monitor_events`] or
	/// [`EventsProvider::process_pending_events`].
	///
	/// Note that callbacks registered on the [`Future`] MUST NOT call back into this
	/// [`ChainMonitor`] and should instead register actions to be taken later.
	///
	/// [`EventsProvider::process_pending_events`]: crate::events::EventsProvider::process_pending_events
	pub fn get_update_future(&self) -> std::sync::Arc<crate::lightning::util::wakers::Future> {
		let mut ret = self.inner.get_update_future();
		std::sync::Arc::new(crate::lightning::util::wakers::Future { inner: std::sync::RwLock::new(Some(ret)) })
	}
	/// Triggers rebroadcasts/fee-bumps of pending claims from a force-closed channel. This is
	/// crucial in preventing certain classes of pinning attacks, detecting substantial mempool
	/// feerate changes between blocks, and ensuring reliability if broadcasting fails. We recommend
	/// invoking this every 30 seconds, or lower if running in an environment with spotty
	/// connections, like on mobile.
	pub fn rebroadcast_pending_claims(&self) {
		let mut ret = self.inner.rebroadcast_pending_claims();
		ret
	}
	/// Triggers rebroadcasts of pending claims from force-closed channels after a transaction
	/// signature generation failure.
	///
	/// `monitor_opt` can be used as a filter to only trigger them for a specific channel monitor.
	pub fn signer_unblocked(&self, monitor_opt: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>) {
		let mut ret = self.inner.signer_unblocked(monitor_opt.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret
	}
	/// Archives fully resolved channel monitors by calling [`Persist::archive_persisted_channel`].
	///
	/// This is useful for pruning fully resolved monitors from the monitor set and primary
	/// storage so they are not kept in memory and reloaded on restart.
	///
	/// Should be called occasionally (once every handful of blocks or on startup).
	///
	/// Depending on the implementation of [`Persist::archive_persisted_channel`] the monitor
	/// data could be moved to an archive location or removed entirely.
	pub fn archive_fully_resolved_channel_monitors(&self) {
		let mut ret = self.inner.archive_fully_resolved_channel_monitors();
		ret
	}
	/// Loads a [`ChannelMonitor`] which already exists on disk after startup.
	///
	/// Using this over [`chain::Watch::watch_channel`] avoids re-persisting a [`ChannelMonitor`]
	/// that hasn't changed, slowing down startup.
	///
	/// Note that this method *can* be used if additional blocks were replayed against the
	/// [`ChannelMonitor`] or if a [`ChannelMonitorUpdate`] loaded from disk was replayed such that
	/// it will replayed on startup, and in general can only *not* be used if you directly accessed
	/// the [`ChannelMonitor`] and changed its state in some way that will not be replayed again on
	/// a restart. Such direct access should generally never occur for most LDK-based nodes.
	///
	/// For [`ChannelMonitor`]s which were last serialized by an LDK version prior to 0.1 this will
	/// fall back to calling [`chain::Watch::watch_channel`] and persisting the [`ChannelMonitor`].
	/// See the release notes for LDK 0.1 for more information on this requirement.
	///
	/// [`ChannelMonitor`]s which do not need to be persisted (i.e. were last written by LDK 0.1 or
	/// later) will be loaded without persistence and this method will return
	/// [`ChannelMonitorUpdateStatus::Completed`].
	pub fn load_existing_monitor(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, monitor: std::sync::Arc<crate::lightning::chain::channelmonitor::ChannelMonitor>) -> Result<crate::lightning::chain::ChannelMonitorUpdateStatus, crate::UnitError> {
		let mut ret = self.inner.load_existing_monitor({ let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, Clone::clone(&*monitor.inner));
		match ret {
			Ok(res) => Ok(crate::lightning::chain::ChannelMonitorUpdateStatus::from_native(&res)),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns the number of pending monitor operations queued for later execution.
	///
	/// When the `ChainMonitor` is constructed with `deferred` set to `true`,
	/// [`chain::Watch::watch_channel`] and [`chain::Watch::update_channel`] calls are queued
	/// instead of being executed immediately. Call this method to determine how many operations
	/// are waiting, then pass the result to [`Self::flush`] to process them.
	pub fn pending_operation_count(&self) -> u64 {
		let mut ret = self.inner.pending_operation_count();
		ret as u64
	}
	/// Flushes the first `count` pending monitor operations that were queued while the
	/// `ChainMonitor` operates in deferred mode. `count` must not exceed the number of
	/// pending operations returned by [`Self::pending_operation_count`].
	///
	/// A typical usage pattern is to call [`Self::pending_operation_count`], persist the
	/// [`ChannelManager`], then pass the count to this method to flush the queued operations.
	///
	/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
	pub fn flush(&self, count: u64, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) {
		let mut ret = self.inner.flush(count as usize, &(Clone::clone(&*logger)));
		ret
	}
	/// Gets the [`LockedChannelMonitor`] for a given channel ID, returning an `Err` if no
	/// such [`ChannelMonitor`] is currently being monitored for.
	///
	/// Note that the result holds a mutex over our monitor set, and should not be held
	/// indefinitely.
	///
	/// The returned LockedChannelMonitor holds no lock: each call on it takes the lock for just that call,
	/// by running this method again with the arguments given here (of which it keeps a copy).
	/// Should this method by then no longer return a LockedChannelMonitor for them, that call panics.
	pub fn get_monitor(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>) -> Result<std::sync::Arc<crate::lightning::chain::chainmonitor::LockedChannelMonitor>, crate::UnitError> {
		let lock_args: (lightning::ln::types::ChannelId,) = ({ let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },);
		let view_res = {
			let mut ret = <lightning::chain::chainmonitor::ChainMonitor<crate::lightning::sign::ecdsa::AnyEcdsaChannelSigner, crate::lightning::chain::AnyFilter, crate::lightning::chain::chaininterface::AnyBroadcasterInterface, crate::lightning::chain::chaininterface::AnyFeeEstimator, crate::lightning::util::logger::AnyLogger, crate::lightning::chain::chainmonitor::AnyPersist, crate::lightning::sign::AnyEntropySource>>::get_monitor(&*self.inner, Clone::clone(&lock_args.0));
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(()) => Err(Err(crate::UnitError::Unit)) }.map(|(view_guard, view_extra)| { drop(view_guard); view_extra })
		};
		let view_res = view_res.map(|view_extra| (std::sync::Arc::new(crate::lightning::chain::chainmonitor::LockedChannelMonitor { parent: std::sync::Arc::clone(&self.inner), lock_args }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
}

#[uniffi::export]
impl ChainMonitor {
	/// This ChainMonitor as an implementation of BaseMessageHandler (its native implementation of the trait): an
	/// [`AnyBaseMessageHandler`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_base_message_handler(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::ln::msgs::AnyBaseMessageHandler> {
		std::sync::Arc::new(crate::lightning::ln::msgs::AnyBaseMessageHandler { inner: crate::lightning::ln::msgs::BaseMessageHandlerImpl::ChainMonitor(self) })
	}
	/// This ChainMonitor as an implementation of SendOnlyMessageHandler (its native implementation of the trait): an
	/// [`AnySendOnlyMessageHandler`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_send_only_message_handler(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::ln::msgs::AnySendOnlyMessageHandler> {
		std::sync::Arc::new(crate::lightning::ln::msgs::AnySendOnlyMessageHandler { inner: crate::lightning::ln::msgs::SendOnlyMessageHandlerImpl::ChainMonitor(self) })
	}
	/// This ChainMonitor as an implementation of Listen (its native implementation of the trait): an
	/// [`AnyListen`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_listen(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::chain::AnyListen> {
		std::sync::Arc::new(crate::lightning::chain::AnyListen { inner: crate::lightning::chain::ListenImpl::ChainMonitor(self) })
	}
	/// This ChainMonitor as an implementation of Confirm (its native implementation of the trait): an
	/// [`AnyConfirm`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_confirm(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::chain::AnyConfirm> {
		std::sync::Arc::new(crate::lightning::chain::AnyConfirm { inner: crate::lightning::chain::ConfirmImpl::ChainMonitor(self) })
	}
	/// This ChainMonitor as an implementation of Watch (its native implementation of the trait): an
	/// [`AnyWatch`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_watch(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::chain::AnyWatch> {
		std::sync::Arc::new(crate::lightning::chain::AnyWatch { inner: crate::lightning::chain::WatchImpl::ChainMonitor(self) })
	}
	/// This ChainMonitor as an implementation of EventsProvider (its native implementation of the trait): an
	/// [`AnyEventsProvider`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_events_provider(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::events::AnyEventsProvider> {
		std::sync::Arc::new(crate::lightning::events::AnyEventsProvider { inner: crate::lightning::events::EventsProviderImpl::ChainMonitor(self) })
	}
}
