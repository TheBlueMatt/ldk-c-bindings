// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module contains a simple key-value store trait [`KVStoreSync`] that
//! allows one to implement the persistence for [`ChannelManager`], [`NetworkGraph`],
//! and [`ChannelMonitor`] all in one place.
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
//! [`NetworkGraph`]: crate::routing::gossip::NetworkGraph

/// A struct representing a name for a channel monitor.
///
/// `MonitorName` is primarily used within the [`MonitorUpdatingPersister`]
/// in functions that store or retrieve [`ChannelMonitor`] snapshots.
/// It provides a consistent way to generate a unique key for channel
/// monitors based on the channel's funding [`OutPoint`] for v1 channels or
/// [`ChannelId`] for v2 channels. Use [`ChannelMonitor::persistence_key`] to
/// obtain the correct `MonitorName`.
///
/// While users of the Lightning Dev Kit library generally won't need
/// to interact with [`MonitorName`] directly, it can be useful for:
/// - Custom persistence implementations
/// - Debugging or logging channel monitor operations
/// - Extending the functionality of the `MonitorUpdatingPersister`
///
/// # Examples
///
/// ```
/// use std::str::FromStr;
///
/// use bitcoin::Txid;
/// use bitcoin::hashes::hex::FromHex;
///
/// use lightning::util::persist::MonitorName;
/// use lightning::chain::transaction::OutPoint;
/// use lightning::ln::types::ChannelId;
///
/// // v1 channel
/// let outpoint = OutPoint {
///\t txid: Txid::from_str(\"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\").unwrap(),
///\t index: 1,
/// };
/// let monitor_name = MonitorName::V1Channel(outpoint);
/// assert_eq!(&monitor_name.to_string(), \"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1\");
///
/// // v2 channel
/// let channel_id = ChannelId(<[u8; 32]>::from_hex(\"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\").unwrap());
/// let monitor_name = MonitorName::V2Channel(channel_id);
/// assert_eq!(&monitor_name.to_string(), \"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\");
///
/// // Using MonitorName to generate a storage key
/// let storage_key = format!(\"channel_monitors/{}\", monitor_name);
/// ```
#[derive(Clone, uniffi::Enum)]
pub enum MonitorName {
	/// The outpoint of the channel's funding transaction.
	V1Channel(std::sync::Arc<crate::lightning::chain::transaction::OutPoint>),
	/// The id of the channel produced by [`ChannelId::v2_from_revocation_basepoints`].
	V2Channel(std::sync::Arc<crate::lightning::ln::types::ChannelId>),
}
impl MonitorName {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::persist::MonitorName) -> Self {
		match native {
			lightning::util::persist::MonitorName::V1Channel(orig_a, ..) => MonitorName::V1Channel(std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: Clone::clone(orig_a) })),
			lightning::util::persist::MonitorName::V2Channel(orig_a, ..) => MonitorName::V2Channel(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: Clone::clone(orig_a) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of MonitorName are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::util::persist::MonitorName {
		match self {
			MonitorName::V1Channel(orig_a) => lightning::util::persist::MonitorName::V1Channel(Clone::clone(&orig_a.inner)),
			MonitorName::V2Channel(orig_a) => lightning::util::persist::MonitorName::V2Channel(Clone::clone(&orig_a.inner)),
		}
	}
}

/// A struct representing a name for a channel monitor update.
///
/// [`UpdateName`] is primarily used within the [`MonitorUpdatingPersister`] in
/// functions that store or retrieve partial updates to channel monitors. It
/// provides a consistent way to generate and parse unique identifiers for
/// monitor updates based on their sequence number.
///
/// The name is derived from the update's sequence ID, which is a monotonically
/// increasing u64 value. This format allows for easy ordering of updates and
/// efficient storage and retrieval in key-value stores.
///
/// # Usage
///
/// While users of the Lightning Dev Kit library generally won't need to
/// interact with `UpdateName` directly, it still can be useful for custom
/// persistence implementations. The u64 value is the update_id that can be
/// compared with [ChannelMonitor::get_latest_update_id] to check if this update
/// has been applied to the channel monitor or not, which is useful for pruning
/// stale channel monitor updates off persistence.
///
/// # Examples
///
/// ```
/// use lightning::util::persist::UpdateName;
///
/// let update_id: u64 = 42;
/// let update_name = UpdateName::from(update_id);
/// assert_eq!(update_name.as_str(), \"42\");
///
/// // Using UpdateName to generate a storage key
/// let monitor_name = \"some_monitor_name\";
/// let storage_key = format!(\"channel_monitor_updates/{}/{}\", monitor_name, update_name.as_str());
/// ```
#[derive(uniffi::Object)]
pub struct UpdateName {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::persist::UpdateName,
}
#[uniffi::export]
impl UpdateName {
	pub fn get_a(&self) -> u64 {
		let inner_val = &self.inner.0;
		*inner_val
	}
	/// Constructs an [`UpdateName`], after verifying that an update sequence ID
	/// can be derived from the given `name`.
	#[uniffi::constructor]
	pub fn new(name: String) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::util::persist::UpdateName>::new(name);
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}
