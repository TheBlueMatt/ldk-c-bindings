// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! The [`NetworkGraph`] stores the network gossip and [`P2PGossipSync`] fetches it from peers

/// A compressed pubkey which a node uses to sign announcements and decode HTLCs routed through it.
///
/// This type stores a simple byte array which is not checked for validity (i.e. that it describes
/// a point which lies on the secp256k1 curve), unlike [`PublicKey`], as validity checking would
/// otherwise represent a large portion of [`NetworkGraph`] deserialization time (and RGS
/// application).
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct NodeId {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::gossip::NodeId>,
}
impl core::fmt::Debug for NodeId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for NodeId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for NodeId {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for NodeId {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl NodeId {
	/// Constructs a NodeId from a PublicKey
	#[uniffi::constructor]
	pub fn from_public_key(value: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::gossip::NodeId::from(value)) }
	}
	/// Serialize the NodeId object into a byte array which can be read by NodeId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a NodeId from a byte array, created by NodeId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::gossip::NodeId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this NodeId: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a new NodeId from a public key
	#[uniffi::constructor]
	pub fn from_pubkey(pubkey: bitcoin::secp256k1::PublicKey) -> Self {
		let mut ret = <lightning::routing::gossip::NodeId>::from_pubkey(&pubkey);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a new NodeId from a slice of bytes
	#[uniffi::constructor]
	pub fn from_slice(bytes: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		let mut ret = <lightning::routing::gossip::NodeId>::from_slice(&bytes);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Get the public key slice from this NodeId
	pub fn as_slice(&self) -> Vec<u8> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_slice();
		ret.iter().map(|inner_val| *inner_val).collect()
	}
	/// Get the public key as an array from this NodeId
	pub fn as_array(&self) -> crate::custom_types::Bytes33 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_array();
		crate::custom_types::Bytes33(*ret)
	}
	/// Get the public key from this NodeId
	pub fn as_pubkey(&self) -> Result<bitcoin::secp256k1::PublicKey, crate::Secp256k1Error> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_pubkey();
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::Secp256k1Error::from_native(&e)),
		}
	}
}

/// Represents the network as nodes and channels between them
#[derive(uniffi::Object)]
#[uniffi::export(Display, Eq)]
pub struct NetworkGraph {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>,
}
impl core::fmt::Display for NetworkGraph {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner, f)
	}
}
impl core::cmp::PartialEq for NetworkGraph {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner, &*other.inner)
	}
}
#[uniffi::export]
impl NetworkGraph {
	/// Serialize the NetworkGraph object into a byte array which can be read by NetworkGraph::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner)
	}
	/// Read a NetworkGraph from a byte array, created by NetworkGraph::write, given the
	/// additional arguments its deserialization requires.
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>, arg_a: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		let args = crate::lightning::util::logger::LoggerAdapter { inner: arg_a };
		match <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter> as lightning::util::ser::ReadableArgs<crate::lightning::util::logger::LoggerAdapter>>::read(&mut &ser[..], args) {
			Ok(res) => Ok(Self { inner: std::sync::Arc::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Handles any network updates originating from [`Event`]s.
	///
	/// [`Event`]: crate::events::Event
	pub fn handle_network_update(&self, network_update: crate::lightning::routing::gossip::NetworkUpdate) {
		let mut ret = self.inner.handle_network_update(&(network_update.into_native()));
		ret
	}
	/// Gets the chain hash for this network graph.
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let mut ret = self.inner.get_chain_hash();
		ret
	}
	/// Creates a new, empty, network graph.
	#[uniffi::constructor]
	pub fn new(network: bitcoin::network::Network, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::new(network, crate::lightning::util::logger::LoggerAdapter { inner: logger });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// The unix timestamp provided by the most recent rapid gossip sync.
	/// It will be set by the rapid sync process after every sync completion.
	pub fn get_last_rapid_gossip_sync_timestamp(&self) -> Option<u32> {
		let mut ret = self.inner.get_last_rapid_gossip_sync_timestamp();
		ret.map(|inner_ret| inner_ret)
	}
	/// Update the unix timestamp provided by the most recent rapid gossip sync.
	/// This should be done automatically by the rapid sync process after every sync completion.
	pub fn set_last_rapid_gossip_sync_timestamp(&self, last_rapid_gossip_sync_timestamp: u32) {
		let mut ret = self.inner.set_last_rapid_gossip_sync_timestamp(last_rapid_gossip_sync_timestamp);
		ret
	}
	/// For an already known node (from channel announcements), update its stored properties from a
	/// given node announcement.
	///
	/// You probably don't want to call this directly, instead relying on a P2PGossipSync's
	/// RoutingMessageHandler implementation to call it indirectly. This may be useful to accept
	/// routing messages from a source using a protocol other than the lightning P2P protocol.
	pub fn update_node_from_announcement(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.update_node_from_announcement(&*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// For an already known node (from channel announcements), update its stored properties from a
	/// given node announcement without verifying the associated signatures. Because we aren't
	/// given the associated signatures here we cannot relay the node announcement to any of our
	/// peers.
	pub fn update_node_from_unsigned_announcement(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedNodeAnnouncement>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.update_node_from_unsigned_announcement(&*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Store or update channel info from a channel announcement.
	///
	/// You probably don't want to call this directly, instead relying on a [`P2PGossipSync`]'s
	/// [`RoutingMessageHandler`] implementation to call it indirectly. This may be useful to accept
	/// routing messages from a source using a protocol other than the lightning P2P protocol.
	///
	/// If a [`UtxoLookup`] object is provided via `utxo_lookup`, it will be called to verify
	/// the corresponding UTXO exists on chain and is correctly-formatted.
	pub fn update_channel_from_announcement(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>, utxo_lookup: Option<std::sync::Arc<dyn crate::lightning::routing::utxo::UtxoLookup>>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.update_channel_from_announcement(&*msg.inner.read().unwrap(), &utxo_lookup.map(|inner_arg| crate::lightning::routing::utxo::UtxoLookupAdapter { inner: inner_arg }));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Store or update channel info from a channel announcement.
	///
	/// You probably don't want to call this directly, instead relying on a [`P2PGossipSync`]'s
	/// [`RoutingMessageHandler`] implementation to call it indirectly. This may be useful to accept
	/// routing messages from a source using a protocol other than the lightning P2P protocol.
	///
	/// This will skip verification of if the channel is actually on-chain.
	pub fn update_channel_from_announcement_no_lookup(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.update_channel_from_announcement_no_lookup(&*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Store or update channel info from a channel announcement without verifying the associated
	/// signatures. Because we aren't given the associated signatures here we cannot relay the
	/// channel announcement to any of our peers.
	///
	/// If a [`UtxoLookup`] object is provided via `utxo_lookup`, it will be called to verify
	/// the corresponding UTXO exists on chain and is correctly-formatted.
	pub fn update_channel_from_unsigned_announcement(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement>, utxo_lookup: Option<std::sync::Arc<dyn crate::lightning::routing::utxo::UtxoLookup>>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.update_channel_from_unsigned_announcement(&*msg.inner.read().unwrap(), &utxo_lookup.map(|inner_arg| crate::lightning::routing::utxo::UtxoLookupAdapter { inner: inner_arg }));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Update channel from partial announcement data received via rapid gossip sync
	///
	/// `timestamp: u64`: Timestamp emulating the backdated original announcement receipt (by the
	/// rapid gossip sync server)
	///
	/// All other parameters as used in [`msgs::UnsignedChannelAnnouncement`] fields.
	pub fn add_channel_from_partial_announcement(&self, short_channel_id: u64, capacity_sats: Option<u64>, timestamp: u64, features: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>, node_id_1: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, node_id_2: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.add_channel_from_partial_announcement(short_channel_id, capacity_sats.map(|inner_arg| inner_arg), timestamp, { let inner_lock = features.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = node_id_1.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = node_id_2.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Marks a channel in the graph as failed permanently.
	///
	/// The channel and any node for which this was their last channel are removed from the graph.
	pub fn channel_failed_permanent(&self, short_channel_id: u64) {
		let mut ret = self.inner.channel_failed_permanent(short_channel_id);
		ret
	}
	/// Marks a node in the graph as permanently failed, effectively removing it and its channels
	/// from local storage.
	pub fn node_failed_permanent(&self, node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = self.inner.node_failed_permanent(&node_id);
		ret
	}
	/// Removes information about channels that we haven't heard any updates about in some time.
	/// This can be used regularly to prune the network graph of channels that likely no longer
	/// exist.
	///
	/// While there is no formal requirement that nodes regularly re-broadcast their channel
	/// updates every two weeks, the non-normative section of BOLT 7 currently suggests that
	/// pruning occur for updates which are at least two weeks old, which we implement here.
	///
	/// Note that for users of the `lightning-background-processor` crate this method may be
	/// automatically called regularly for you.
	///
	/// This method will also cause us to stop tracking removed nodes and channels if they have been
	/// in the map for a while so that these can be resynced from gossip in the future.
	///
	/// This method is only available with the `std` feature. See
	/// [`NetworkGraph::remove_stale_channels_and_tracking_with_time`] for non-`std` use.
	pub fn remove_stale_channels_and_tracking(&self) {
		let mut ret = self.inner.remove_stale_channels_and_tracking();
		ret
	}
	/// Removes information about channels that we haven't heard any updates about in some time.
	/// This can be used regularly to prune the network graph of channels that likely no longer
	/// exist.
	///
	/// While there is no formal requirement that nodes regularly re-broadcast their channel
	/// updates every two weeks, the non-normative section of BOLT 7 currently suggests that
	/// pruning occur for updates which are at least two weeks old, which we implement here.
	///
	/// This method will also cause us to stop tracking removed nodes and channels if they have been
	/// in the map for a while so that these can be resynced from gossip in the future.
	///
	///This function takes the current unix time as an argument. For users with the `std` feature
	///enabled, [`NetworkGraph::remove_stale_channels_and_tracking`] may be preferable.
	pub fn remove_stale_channels_and_tracking_with_time(&self, current_time_unix: u64) {
		let mut ret = self.inner.remove_stale_channels_and_tracking_with_time(current_time_unix);
		ret
	}
	/// For an already known (from announcement) channel, update info about one of the directions
	/// of the channel.
	///
	/// You probably don't want to call this directly, instead relying on a [`P2PGossipSync`]'s
	/// [`RoutingMessageHandler`] implementation to call it indirectly. This may be useful to accept
	/// routing messages from a source using a protocol other than the lightning P2P protocol.
	///
	/// If not built with `std`, any updates with a timestamp more than two weeks in the past or
	/// materially in the future will be rejected.
	///
	/// Returns the [`NodeId`]s of both sides of the channel if it was applied.
	pub fn update_channel(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>) -> Result<Option<crate::tuples::TupleNodeIdNodeId>, crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.update_channel(&*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleNodeIdNodeId { a: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_b) }), } })),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// For an already known (from announcement) channel, update info about one of the directions
	/// of the channel without verifying the associated signatures. Because we aren't given the
	/// associated signatures here we cannot relay the channel update to any of our peers.
	///
	/// If not built with `std`, any updates with a timestamp more than two weeks in the past or
	/// materially in the future will be rejected.
	///
	/// Returns the [`NodeId`]s of both sides of the channel if it was applied.
	pub fn update_channel_unsigned(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelUpdate>) -> Result<Option<crate::tuples::TupleNodeIdNodeId>, crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.update_channel_unsigned(&*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleNodeIdNodeId { a: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_b) }), } })),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// For an already known (from announcement) channel, verify the given [`ChannelUpdate`].
	///
	/// This checks whether the update currently is applicable by [`Self::update_channel`].
	///
	/// If not built with `std`, any updates with a timestamp more than two weeks in the past or
	/// materially in the future will be rejected.
	pub fn verify_channel_update(&self, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.verify_channel_update(&*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Returns a read-only view of the network graph.
	///
	/// The returned ReadOnlyNetworkGraph holds no lock: each call on it takes the lock for just that call.
	pub fn read_only(&self) -> std::sync::Arc<crate::lightning::routing::gossip::ReadOnlyNetworkGraph> {
		let lock_args: () = ();
		std::sync::Arc::new(crate::lightning::routing::gossip::ReadOnlyNetworkGraph { parent: std::sync::Arc::clone(&self.inner), lock_args })
	}
}

/// A read-only view of [`NetworkGraph`].
///
/// This object holds no lock: every call on it takes the lock (via the native
/// `NetworkGraph::read_only`) for the duration of that call alone. Consecutive calls are thus not
/// a consistent snapshot - the NetworkGraph may change between them.
#[derive(uniffi::Object)]
pub struct ReadOnlyNetworkGraph {
	/// The object whose `read_only` guard each call acquires
	pub(crate) parent: std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>,
	/// The arguments `read_only` is called with to do so
	pub(crate) lock_args: (),
}
#[uniffi::export]
impl ReadOnlyNetworkGraph {
	/// Returns information on a channel with the given id.
	///
	/// The returned value is a copy: changing it does not change this ReadOnlyNetworkGraph.
	pub fn channel(&self, short_channel_id: u64) -> Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelInfo>> {
		let this_guard = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::read_only(&*self.parent);
		let mut ret = this_guard.channel(short_channel_id);
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::ChannelInfo { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(inner_val))) }))
	}
	/// Returns the list of channels in the graph
	pub fn list_channels(&self) -> Vec<u64> {
		let this_guard = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::read_only(&*self.parent);
		let mut ret = this_guard.list_channels();
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Returns information on a node with the given id.
	///
	/// The returned value is a copy: changing it does not change this ReadOnlyNetworkGraph.
	pub fn node(&self, node_id: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) -> Option<std::sync::Arc<crate::lightning::routing::gossip::NodeInfo>> {
		let this_guard = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::read_only(&*self.parent);
		let mut ret = this_guard.node(&*node_id.inner.read().unwrap());
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::NodeInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Returns the list of nodes in the graph
	pub fn list_nodes(&self) -> Vec<std::sync::Arc<crate::lightning::routing::gossip::NodeId>> {
		let this_guard = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::read_only(&*self.parent);
		let mut ret = this_guard.list_nodes();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Get network addresses by node id.
	/// Returns None if the requested node is completely unknown,
	/// or if node announcement for the node was never received.
	pub fn get_addresses(&self, pubkey: bitcoin::secp256k1::PublicKey) -> Option<Vec<crate::lightning::ln::msgs::SocketAddress>> {
		let this_guard = <lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>::read_only(&*self.parent);
		let mut ret = this_guard.get_addresses(&pubkey);
		ret.map(|inner_ret| inner_ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::SocketAddress::from_native(&inner_ret)).collect())
	}
}

/// Update to the [`NetworkGraph`] based on payment failure information conveyed via the Onion
/// return packet by a node along the route. See [BOLT #4] for details.
///
/// [BOLT #4]: https://github.com/lightning/bolts/blob/master/04-onion-routing.md
#[derive(Clone, uniffi::Enum)]
pub enum NetworkUpdate {
	/// An error indicating that a channel failed to route a payment, which should be applied via
	/// [`NetworkGraph::channel_failed_permanent`] if permanent.
	ChannelFailure {
		/// The short channel id of the closed channel.
		short_channel_id: u64,
		/// Whether the channel should be permanently removed or temporarily disabled until a new
		/// `channel_update` message is received.
		is_permanent: bool,
	},
	/// An error indicating that a node failed to route a payment, which should be applied via
	/// [`NetworkGraph::node_failed_permanent`] if permanent.
	NodeFailure {
		/// The node id of the failed node.
		node_id: bitcoin::secp256k1::PublicKey,
		/// Whether the node should be permanently removed from consideration or can be restored
		/// when a new `channel_update` message is received.
		is_permanent: bool,
	},
}
impl NetworkUpdate {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::gossip::NetworkUpdate) -> Self {
		match native {
			lightning::routing::gossip::NetworkUpdate::ChannelFailure { short_channel_id, is_permanent, .. } => NetworkUpdate::ChannelFailure {
				short_channel_id: *short_channel_id,
				is_permanent: *is_permanent,
			},
			lightning::routing::gossip::NetworkUpdate::NodeFailure { node_id, is_permanent, .. } => NetworkUpdate::NodeFailure {
				node_id: Clone::clone(node_id),
				is_permanent: *is_permanent,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of NetworkUpdate are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::routing::gossip::NetworkUpdate {
		match self {
			NetworkUpdate::ChannelFailure { short_channel_id, is_permanent, } => lightning::routing::gossip::NetworkUpdate::ChannelFailure {
				short_channel_id: short_channel_id,
				is_permanent: is_permanent,
			},
			NetworkUpdate::NodeFailure { node_id, is_permanent, } => lightning::routing::gossip::NetworkUpdate::NodeFailure {
				node_id: node_id,
				is_permanent: is_permanent,
			},
		}
	}
}

/// Serialize the NetworkUpdate into a byte array which can be read by network_update_read
#[uniffi::export]
pub fn network_update_write(obj: crate::lightning::routing::gossip::NetworkUpdate) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a NetworkUpdate from a byte array, created by network_update_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn network_update_read(ser: Vec<u8>) -> Result<Option<crate::lightning::routing::gossip::NetworkUpdate>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::routing::gossip::NetworkUpdate as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::routing::gossip::NetworkUpdate::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Receives and validates network updates from peers,
/// stores authentic and relevant data as a network graph.
/// This network graph is then used for routing payments.
/// Provides interface to help with initial routing sync by
/// serving historical announcements.
#[derive(uniffi::Object)]
pub struct P2PGossipSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::routing::gossip::P2PGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::routing::utxo::UtxoLookupAdapter, crate::lightning::util::logger::LoggerAdapter>>,
}
#[uniffi::export]
impl P2PGossipSync {
	/// Creates a new tracker of the actual state of the network of channels and nodes,
	/// assuming an existing [`NetworkGraph`].
	///
	/// UTXO lookup is used to make sure announced channels exist on-chain, channel data is
	/// correct, and the announcement is signed with channel owners' keys.
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, utxo_lookup: Option<std::sync::Arc<dyn crate::lightning::routing::utxo::UtxoLookup>>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::routing::gossip::P2PGossipSync<std::sync::Arc<lightning::routing::gossip::NetworkGraph<crate::lightning::util::logger::LoggerAdapter>>, crate::lightning::routing::utxo::UtxoLookupAdapter, crate::lightning::util::logger::LoggerAdapter>>::new(std::sync::Arc::clone(&network_graph.inner), utxo_lookup.map(|inner_arg| crate::lightning::routing::utxo::UtxoLookupAdapter { inner: inner_arg }), crate::lightning::util::logger::LoggerAdapter { inner: logger });
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Gets a [`Future`] which will resolve the next time an async validation of gossip data
	/// completes.
	///
	/// If the [`UtxoLookup`] provided in [`P2PGossipSync::new`] does not return
	/// [`UtxoResult::Async`] values, the returned [`Future`] will never resolve
	///
	/// [`UtxoResult::Async`]: crate::routing::utxo::UtxoResult::Async
	pub fn validation_completion_future(&self) -> std::sync::Arc<crate::lightning::util::wakers::Future> {
		let mut ret = self.inner.validation_completion_future();
		std::sync::Arc::new(crate::lightning::util::wakers::Future { inner: std::sync::RwLock::new(Some(ret)) })
	}
}

// (Reached by foreign code through the as_routing_message_handler view below)
impl crate::lightning::ln::msgs::RoutingMessageHandler for P2PGossipSync {
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*self.inner, their_node_id);
		ret
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&*self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn handle_node_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>) -> Result<bool, crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_node_announcement(&*self.inner, their_node_id.map(|inner_arg| inner_arg), &*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn handle_channel_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>) -> Result<bool, crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_channel_announcement(&*self.inner, their_node_id.map(|inner_arg| inner_arg), &*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn handle_channel_update(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>) -> Result<Option<crate::tuples::TupleNodeIdNodeId>, crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_channel_update(&*self.inner, their_node_id.map(|inner_arg| inner_arg), &*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleNodeIdNodeId { a: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_b) }), } })),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn get_next_channel_announcement(&self, starting_point: u64) -> Option<crate::tuples::TupleChannelAnnouncementOptionChannelUpdateOptionChannelUpdate> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::get_next_channel_announcement(&*self.inner, starting_point);
		ret.map(|inner_ret| { let (orig_a, orig_b, orig_c) = inner_ret; crate::tuples::TupleChannelAnnouncementOptionChannelUpdateOptionChannelUpdate { a: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelAnnouncement { inner: std::sync::RwLock::new(orig_a) }), b: orig_b.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(inner_ret) })), c: orig_c.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(inner_ret) })), } })
	}
	fn get_next_node_announcement(&self, starting_point: Option<std::sync::Arc<crate::lightning::routing::gossip::NodeId>>) -> Option<std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::get_next_node_announcement(&*self.inner, starting_point.as_ref().map(|inner_arg| Clone::clone(&*inner_arg.inner.read().unwrap())).as_ref());
		ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::NodeAnnouncement { inner: std::sync::RwLock::new(inner_ret) }))
	}
	fn handle_reply_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ReplyChannelRange>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_reply_channel_range(&*self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn handle_reply_short_channel_ids_end(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ReplyShortChannelIdsEnd>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_reply_short_channel_ids_end(&*self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn handle_query_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::QueryChannelRange>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_query_channel_range(&*self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn handle_query_short_channel_ids(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::QueryShortChannelIds>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_query_short_channel_ids(&*self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	fn processing_queue_high(&self) -> bool {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::processing_queue_high(&*self.inner);
		ret
	}
}

// (Reached by foreign code through the as_base_message_handler view below)
impl crate::lightning::ln::msgs::BaseMessageHandler for P2PGossipSync {
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*self.inner, their_node_id);
		ret
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&*self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

#[uniffi::export]
impl P2PGossipSync {
	/// This P2PGossipSync as an implementation of RoutingMessageHandler (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_routing_message_handler(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::ln::msgs::RoutingMessageHandler> {
		self
	}
	/// This P2PGossipSync as an implementation of BaseMessageHandler (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_base_message_handler(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::ln::msgs::BaseMessageHandler> {
		self
	}
}

/// Verifies the signature of a [`NodeAnnouncement`].
///
/// Returns an error if it is invalid.
#[uniffi::export]
pub fn verify_node_announcement(msg: std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
	let mut ret = lightning::routing::gossip::verify_node_announcement(&*msg.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
	match ret {
		Ok(res) => Ok(()),
		Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
	}
}

/// Verifies all signatures included in a [`ChannelAnnouncement`].
///
/// Returns an error if one of the signatures is invalid.
#[uniffi::export]
pub fn verify_channel_announcement(msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
	let mut ret = lightning::routing::gossip::verify_channel_announcement(&*msg.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
	match ret {
		Ok(res) => Ok(()),
		Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
	}
}

/// Details about one direction of a channel as received within a [`ChannelUpdate`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq)]
pub struct ChannelUpdateInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::gossip::ChannelUpdateInfo>,
}
impl core::fmt::Debug for ChannelUpdateInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for ChannelUpdateInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelUpdateInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ChannelUpdateInfo {
	/// Constructs a new ChannelUpdateInfo given each field
	#[uniffi::constructor]
	pub fn new(htlc_minimum_msat_arg: u64, htlc_maximum_msat_arg: u64, fees_arg: std::sync::Arc<crate::lightning_types::routing::RoutingFees>, last_update_arg: u32, cltv_expiry_delta_arg: u16, enabled_arg: bool, last_update_message_arg: Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::gossip::ChannelUpdateInfo {
			htlc_minimum_msat: htlc_minimum_msat_arg,
			htlc_maximum_msat: htlc_maximum_msat_arg,
			fees: { let inner_lock = fees_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			last_update: last_update_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
			enabled: enabled_arg,
			last_update_message: last_update_message_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the ChannelUpdateInfo object into a byte array which can be read by ChannelUpdateInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelUpdateInfo from a byte array, created by ChannelUpdateInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::gossip::ChannelUpdateInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The minimum value, which must be relayed to the next hop via the channel
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_minimum_msat;
		*inner_val
	}
	/// The minimum value, which must be relayed to the next hop via the channel
	pub fn set_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_minimum_msat = val;
	}
	/// The maximum value which may be relayed to the next hop via the channel.
	pub fn get_htlc_maximum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_maximum_msat;
		*inner_val
	}
	/// The maximum value which may be relayed to the next hop via the channel.
	pub fn set_htlc_maximum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_maximum_msat = val;
	}
	/// Fees charged when the channel is used for routing
	///
	/// The returned value is a copy: changing it does not change this ChannelUpdateInfo. To change this
	/// ChannelUpdateInfo, pass the changed value to `set_fees`.
	pub fn get_fees(&self) -> std::sync::Arc<crate::lightning_types::routing::RoutingFees> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fees;
		std::sync::Arc::new(crate::lightning_types::routing::RoutingFees { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Fees charged when the channel is used for routing
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelUpdateInfo.
	pub fn set_fees(&self, val: std::sync::Arc<crate::lightning_types::routing::RoutingFees>) {
		self.inner.write().unwrap().fees = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// When the last update to the channel direction was issued.
	/// Value is opaque, as set in the announcement.
	pub fn get_last_update(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).last_update;
		*inner_val
	}
	/// When the last update to the channel direction was issued.
	/// Value is opaque, as set in the announcement.
	pub fn set_last_update(&self, val: u32) {
		self.inner.write().unwrap().last_update = val;
	}
	/// The difference in CLTV values that you must have when routing through this channel.
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		*inner_val
	}
	/// The difference in CLTV values that you must have when routing through this channel.
	pub fn set_cltv_expiry_delta(&self, val: u16) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// Whether the channel can be currently used for payments (in this one direction).
	pub fn get_enabled(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).enabled;
		*inner_val
	}
	/// Whether the channel can be currently used for payments (in this one direction).
	pub fn set_enabled(&self, val: bool) {
		self.inner.write().unwrap().enabled = val;
	}
	/// Most recent update for the channel received from the network
	/// Mostly redundant with the data we store in fields explicitly.
	/// Everything else is useful only for sending out for initial routing sync.
	/// Not stored if contains excess data to prevent DoS.
	///
	/// The returned value is a copy: changing it does not change this ChannelUpdateInfo. To change this
	/// ChannelUpdateInfo, pass the changed value to `set_last_update_message`.
	pub fn get_last_update_message(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).last_update_message;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Most recent update for the channel received from the network
	/// Mostly redundant with the data we store in fields explicitly.
	/// Everything else is useful only for sending out for initial routing sync.
	/// Not stored if contains excess data to prevent DoS.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelUpdateInfo.
	pub fn set_last_update_message(&self, val: Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>>) {
		self.inner.write().unwrap().last_update_message = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this ChannelUpdateInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Details about a channel (both directions).
/// Received within a channel announcement.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq)]
pub struct ChannelInfo {
	/// The underlying native Rust object, shared with the views borrowing from it: whatever
	/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under
	/// a live view
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::routing::gossip::ChannelInfo>>,
}
impl core::fmt::Debug for ChannelInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&**self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for ChannelInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&**self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&**self.inner.read().unwrap(), &**other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ChannelInfo {
	/// Serialize the ChannelInfo object into a byte array which can be read by ChannelInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&**self.inner.read().unwrap())
	}
	/// Read a ChannelInfo from a byte array, created by ChannelInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::gossip::ChannelInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Protocol features of a channel communicated during its announcement
	///
	/// The returned value is a copy: changing it does not change this ChannelInfo. To change this
	/// ChannelInfo, pass the changed value to `set_features`.
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).features;
		std::sync::Arc::new(crate::lightning_types::features::ChannelFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Protocol features of a channel communicated during its announcement
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelInfo.
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Source node of the first direction of a channel
	///
	/// The returned value is a copy: changing it does not change this ChannelInfo. To change this
	/// ChannelInfo, pass the changed value to `set_node_one`.
	pub fn get_node_one(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).node_one;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Source node of the first direction of a channel
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelInfo.
	pub fn set_node_one(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).node_one = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Source node of the second direction of a channel
	///
	/// The returned value is a copy: changing it does not change this ChannelInfo. To change this
	/// ChannelInfo, pass the changed value to `set_node_two`.
	pub fn get_node_two(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).node_two;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Source node of the second direction of a channel
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelInfo.
	pub fn set_node_two(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).node_two = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The channel capacity as seen on-chain, if chain lookup is available.
	pub fn get_capacity_sats(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).capacity_sats;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The channel capacity as seen on-chain, if chain lookup is available.
	pub fn set_capacity_sats(&self, val: Option<u64>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).capacity_sats = val.map(|inner_arg| inner_arg);
	}
	/// Details about the first direction of a channel
	///
	/// The returned value is a copy: changing it does not change this ChannelInfo. To change this
	/// ChannelInfo, pass the changed value to `set_one_to_two`.
	pub fn get_one_to_two(&self) -> Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelUpdateInfo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).one_to_two;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::ChannelUpdateInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Details about the first direction of a channel
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelInfo.
	pub fn set_one_to_two(&self, val: Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelUpdateInfo>>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).one_to_two = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Details about the second direction of a channel
	///
	/// The returned value is a copy: changing it does not change this ChannelInfo. To change this
	/// ChannelInfo, pass the changed value to `set_two_to_one`.
	pub fn get_two_to_one(&self) -> Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelUpdateInfo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).two_to_one;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::ChannelUpdateInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Details about the second direction of a channel
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelInfo.
	pub fn set_two_to_one(&self, val: Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelUpdateInfo>>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).two_to_one = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// An initial announcement of the channel
	/// Mostly redundant with the data we store in fields explicitly.
	/// Everything else is useful only for sending out for initial routing sync.
	/// Not stored if contains excess data to prevent DoS.
	///
	/// The returned value is a copy: changing it does not change this ChannelInfo. To change this
	/// ChannelInfo, pass the changed value to `set_announcement_message`.
	pub fn get_announcement_message(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).announcement_message;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelAnnouncement { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// An initial announcement of the channel
	/// Mostly redundant with the data we store in fields explicitly.
	/// Everything else is useful only for sending out for initial routing sync.
	/// Not stored if contains excess data to prevent DoS.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelInfo.
	pub fn set_announcement_message(&self, val: Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).announcement_message = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this ChannelInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&**self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(native_copy)) })
	}
	/// Returns a [`ChannelUpdateInfo`] based on the direction implied by the channel_flag.
	///
	/// The returned value is a copy: changing it does not change this ChannelInfo.
	pub fn get_directional_info(&self, channel_flags: u8) -> Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelUpdateInfo>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_directional_info(channel_flags);
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::ChannelUpdateInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Returns a [`DirectedChannelInfo`] for the channel directed to the given `target` from a
	/// returned `source`, or `None` if `target` is not one of the channel's counterparties.
	///
	/// The returned DirectedChannelInfo is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn as_directed_to(&self, target: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) -> Option<crate::tuples::TupleDirectedChannelInfoNodeId> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<lightning::routing::gossip::ChannelInfo, crate::lightning::routing::gossip::DirectedChannelInfoLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.as_directed_to(&*target.inner.read().unwrap());
			match ret { Some(view_val) => { let (view_elem_a, view_elem_b) = view_val; let view_rest = (std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(view_elem_b)) }),); match Ok::<_, core::convert::Infallible>((view_elem_a, ())) { Ok((view_guard, view_extra)) => Ok((view_guard, (view_rest, view_extra))), Err(view_fail) => Err((view_rest, view_fail)) } }.map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::routing::gossip::DirectedChannelInfo { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| { let (view_rest, view_res) = match view_res { Ok((view_obj, (view_rest, view_extra))) => (view_rest, Ok((view_obj, view_extra))), Err((view_rest, view_fail)) => (view_rest, Err(view_fail)) }; let view_inner = match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }; crate::tuples::TupleDirectedChannelInfoNodeId { a: view_inner, b: view_rest.0, } })
	}
	/// Returns a [`DirectedChannelInfo`] for the channel directed from the given `source` to a
	/// returned `target`, or `None` if `source` is not one of the channel's counterparties.
	///
	/// The returned DirectedChannelInfo is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn as_directed_from(&self, source: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) -> Option<crate::tuples::TupleDirectedChannelInfoNodeId> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<lightning::routing::gossip::ChannelInfo, crate::lightning::routing::gossip::DirectedChannelInfoLifetime>::try_new(view_owner, |view_this| {
			let mut ret = view_this.as_directed_from(&*source.inner.read().unwrap());
			match ret { Some(view_val) => { let (view_elem_a, view_elem_b) = view_val; let view_rest = (std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(view_elem_b)) }),); match Ok::<_, core::convert::Infallible>((view_elem_a, ())) { Ok((view_guard, view_extra)) => Ok((view_guard, (view_rest, view_extra))), Err(view_fail) => Err((view_rest, view_fail)) } }.map_err(Some), None => Err(None) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::routing::gossip::DirectedChannelInfo { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Some(Ok(view_ok)), Err(Some(view_fail)) => Some(Err(view_fail)), Err(None) => None }.map(|view_res| { let (view_rest, view_res) = match view_res { Ok((view_obj, (view_rest, view_extra))) => (view_rest, Ok((view_obj, view_extra))), Err((view_rest, view_fail)) => (view_rest, Err(view_fail)) }; let view_inner = match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }; crate::tuples::TupleDirectedChannelInfoNodeId { a: view_inner, b: view_rest.0, } })
	}
}

/// A wrapper around [`ChannelInfo`] representing information about the channel as directed from a
/// source node to a target node.
///
/// This is a view of the ChannelInfo whose method returned it, as that object was at the time:
/// later changes to the ChannelInfo do not show through it. It keeps that value alive until it is
/// destroyed or `free`d, after which calling it panics.
#[derive(uniffi::Object)]
pub struct DirectedChannelInfo {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<lightning::routing::gossip::ChannelInfo, DirectedChannelInfoLifetime>>>,
}
/// Names the native DirectedChannelInfo at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct DirectedChannelInfoLifetime;
impl crate::GuardLifetime for DirectedChannelInfoLifetime {
	type Guard<'a> = lightning::routing::gossip::DirectedChannelInfo<'a>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::routing::gossip::DirectedChannelInfo<'static>) -> &'s lightning::routing::gossip::DirectedChannelInfo<'a> { guard }
}
#[uniffi::export]
impl DirectedChannelInfo {
	/// Returns information for the channel.
	///
	/// The returned value is a copy: changing it does not change this DirectedChannelInfo.
	pub fn channel(&self) -> std::sync::Arc<crate::lightning::routing::gossip::ChannelInfo> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelInfo was freed and can no longer be used").get();
		let mut ret = this_guard.channel();
		std::sync::Arc::new(crate::lightning::routing::gossip::ChannelInfo { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
	}
	/// Returns the [`EffectiveCapacity`] of the channel in the direction.
	///
	/// This is either the total capacity from the funding transaction, if known, or the
	/// `htlc_maximum_msat` for the direction as advertised by the gossip network, if known,
	/// otherwise.
	pub fn effective_capacity(&self) -> crate::lightning::routing::gossip::EffectiveCapacity {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelInfo was freed and can no longer be used").get();
		let mut ret = this_guard.effective_capacity();
		crate::lightning::routing::gossip::EffectiveCapacity::from_native(&ret)
	}
	/// Returns the `node_id` of the source hop.
	///
	/// Refers to the `node_id` forwarding the payment to the next hop.
	///
	/// The returned value is a copy: changing it does not change this DirectedChannelInfo.
	pub fn source(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelInfo was freed and can no longer be used").get();
		let mut ret = this_guard.source();
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Returns the `node_id` of the target hop.
	///
	/// Refers to the `node_id` receiving the payment from the previous hop.
	///
	/// The returned value is a copy: changing it does not change this DirectedChannelInfo.
	pub fn target(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelInfo was freed and can no longer be used").get();
		let mut ret = this_guard.target();
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Releases the native DirectedChannelInfo and this view's share of the ChannelInfo it borrows from,
	/// without waiting for this object to be destroyed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap().take();
		drop(freed);
	}
}

/// The effective capacity of a channel for routing purposes.
///
/// While this may be smaller than the actual channel capacity, amounts greater than
/// [`Self::as_msat`] should not be routed through the channel.
#[derive(Clone, uniffi::Enum)]
pub enum EffectiveCapacity {
	/// The available liquidity in the channel known from being a channel counterparty, and thus a
	/// direct hop.
	ExactLiquidity {
		/// Either the inbound or outbound liquidity depending on the direction, denominated in
		/// millisatoshi.
		liquidity_msat: u64,
	},
	/// The maximum HTLC amount in one direction as advertised on the gossip network.
	AdvertisedMaxHTLC {
		/// The maximum HTLC amount denominated in millisatoshi.
		amount_msat: u64,
	},
	/// The total capacity of the channel as determined by the funding transaction.
	Total {
		/// The funding amount denominated in millisatoshi.
		capacity_msat: u64,
		/// The maximum HTLC amount denominated in millisatoshi.
		htlc_maximum_msat: u64,
	},
	/// A capacity sufficient to route any payment, typically used for private channels provided by
	/// an invoice.
	Infinite,
	/// The maximum HTLC amount as provided by an invoice route hint.
	HintMaxHTLC {
		/// The maximum HTLC amount denominated in millisatoshi.
		amount_msat: u64,
	},
	/// A capacity that is unknown possibly because either the chain state is unavailable to know
	/// the total capacity or the `htlc_maximum_msat` was not advertised on the gossip network.
	Unknown,
}
impl EffectiveCapacity {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::gossip::EffectiveCapacity) -> Self {
		match native {
			lightning::routing::gossip::EffectiveCapacity::ExactLiquidity { liquidity_msat, .. } => EffectiveCapacity::ExactLiquidity {
				liquidity_msat: *liquidity_msat,
			},
			lightning::routing::gossip::EffectiveCapacity::AdvertisedMaxHTLC { amount_msat, .. } => EffectiveCapacity::AdvertisedMaxHTLC {
				amount_msat: *amount_msat,
			},
			lightning::routing::gossip::EffectiveCapacity::Total { capacity_msat, htlc_maximum_msat, .. } => EffectiveCapacity::Total {
				capacity_msat: *capacity_msat,
				htlc_maximum_msat: *htlc_maximum_msat,
			},
			lightning::routing::gossip::EffectiveCapacity::Infinite => EffectiveCapacity::Infinite,
			lightning::routing::gossip::EffectiveCapacity::HintMaxHTLC { amount_msat, .. } => EffectiveCapacity::HintMaxHTLC {
				amount_msat: *amount_msat,
			},
			lightning::routing::gossip::EffectiveCapacity::Unknown => EffectiveCapacity::Unknown,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of EffectiveCapacity are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::routing::gossip::EffectiveCapacity {
		match self {
			EffectiveCapacity::ExactLiquidity { liquidity_msat, } => lightning::routing::gossip::EffectiveCapacity::ExactLiquidity {
				liquidity_msat: liquidity_msat,
			},
			EffectiveCapacity::AdvertisedMaxHTLC { amount_msat, } => lightning::routing::gossip::EffectiveCapacity::AdvertisedMaxHTLC {
				amount_msat: amount_msat,
			},
			EffectiveCapacity::Total { capacity_msat, htlc_maximum_msat, } => lightning::routing::gossip::EffectiveCapacity::Total {
				capacity_msat: capacity_msat,
				htlc_maximum_msat: htlc_maximum_msat,
			},
			EffectiveCapacity::Infinite => lightning::routing::gossip::EffectiveCapacity::Infinite,
			EffectiveCapacity::HintMaxHTLC { amount_msat, } => lightning::routing::gossip::EffectiveCapacity::HintMaxHTLC {
				amount_msat: amount_msat,
			},
			EffectiveCapacity::Unknown => lightning::routing::gossip::EffectiveCapacity::Unknown,
		}
	}
}

/// Returns the effective capacity denominated in millisatoshi.
#[uniffi::export]
pub fn effective_capacity_as_msat(this: crate::lightning::routing::gossip::EffectiveCapacity) -> u64 {
	let this_native = this.into_native();
	let mut ret = lightning::routing::gossip::EffectiveCapacity::as_msat(&this_native);
	ret
}

/// Non-relayable information received in the latest node_announcement from this node.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct NodeAnnouncementDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::gossip::NodeAnnouncementDetails>,
}
impl core::fmt::Debug for NodeAnnouncementDetails {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for NodeAnnouncementDetails {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl NodeAnnouncementDetails {
	/// Constructs a new NodeAnnouncementDetails given each field
	#[uniffi::constructor]
	pub fn new(features_arg: std::sync::Arc<crate::lightning_types::features::NodeFeatures>, last_update_arg: u32, rgb_arg: crate::custom_types::Bytes3, alias_arg: std::sync::Arc<crate::lightning::routing::gossip::NodeAlias>, addresses_arg: Vec<crate::lightning::ln::msgs::SocketAddress>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::gossip::NodeAnnouncementDetails {
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			last_update: last_update_arg,
			rgb: rgb_arg.0,
			alias: { let inner_lock = alias_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			addresses: addresses_arg.into_iter().map(|inner_arg| inner_arg.into_native()).collect(),
		}) }
	}
	/// Protocol features the node announced support for
	///
	/// The returned value is a copy: changing it does not change this NodeAnnouncementDetails. To change this
	/// NodeAnnouncementDetails, pass the changed value to `set_features`.
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).features;
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Protocol features the node announced support for
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this NodeAnnouncementDetails.
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::NodeFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// When the last known update to the node state was issued.
	/// Value is opaque, as set in the announcement.
	pub fn get_last_update(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).last_update;
		*inner_val
	}
	/// When the last known update to the node state was issued.
	/// Value is opaque, as set in the announcement.
	pub fn set_last_update(&self, val: u32) {
		self.inner.write().unwrap().last_update = val;
	}
	/// Color assigned to the node
	pub fn get_rgb(&self) -> crate::custom_types::Bytes3 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).rgb;
		crate::custom_types::Bytes3(*inner_val)
	}
	/// Color assigned to the node
	pub fn set_rgb(&self, val: crate::custom_types::Bytes3) {
		self.inner.write().unwrap().rgb = val.0;
	}
	/// Moniker assigned to the node.
	/// May be invalid or malicious (eg control chars),
	/// should not be exposed to the user.
	///
	/// The returned value is a copy: changing it does not change this NodeAnnouncementDetails. To change this
	/// NodeAnnouncementDetails, pass the changed value to `set_alias`.
	pub fn get_alias(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeAlias> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).alias;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeAlias { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Moniker assigned to the node.
	/// May be invalid or malicious (eg control chars),
	/// should not be exposed to the user.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this NodeAnnouncementDetails.
	pub fn set_alias(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeAlias>) {
		self.inner.write().unwrap().alias = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Internet-level addresses via which one can connect to the node
	///
	/// The returned value is a copy: changing it does not change this NodeAnnouncementDetails. To change this
	/// NodeAnnouncementDetails, pass the changed value to `set_addresses`.
	pub fn get_addresses(&self) -> Vec<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).addresses;
		inner_val.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect()
	}
	/// Internet-level addresses via which one can connect to the node
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this NodeAnnouncementDetails.
	pub fn set_addresses(&self, val: Vec<crate::lightning::ln::msgs::SocketAddress>) {
		self.inner.write().unwrap().addresses = val.into_iter().map(|inner_arg| inner_arg.into_native()).collect();
	}
	/// Creates a copy of this NodeAnnouncementDetails: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Information received in the latest node_announcement from this node.
#[derive(Clone, uniffi::Enum)]
pub enum NodeAnnouncementInfo {
	/// An initial announcement of the node
	/// Everything else is useful only for sending out for initial routing sync.
	/// Not stored if contains excess data to prevent DoS.
	Relayed(std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>),
	/// Non-relayable information received in the latest node_announcement from this node.
	Local(std::sync::Arc<crate::lightning::routing::gossip::NodeAnnouncementDetails>),
}
impl NodeAnnouncementInfo {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::routing::gossip::NodeAnnouncementInfo) -> Self {
		match native {
			lightning::routing::gossip::NodeAnnouncementInfo::Relayed(orig_a, ..) => NodeAnnouncementInfo::Relayed(std::sync::Arc::new(crate::lightning::ln::msgs::NodeAnnouncement { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::routing::gossip::NodeAnnouncementInfo::Local(orig_a, ..) => NodeAnnouncementInfo::Local(std::sync::Arc::new(crate::lightning::routing::gossip::NodeAnnouncementDetails { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of NodeAnnouncementInfo are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::routing::gossip::NodeAnnouncementInfo {
		match self {
			NodeAnnouncementInfo::Relayed(orig_a) => lightning::routing::gossip::NodeAnnouncementInfo::Relayed({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			NodeAnnouncementInfo::Local(orig_a) => lightning::routing::gossip::NodeAnnouncementInfo::Local({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the NodeAnnouncementInfo into a byte array which can be read by node_announcement_info_read
#[uniffi::export]
pub fn node_announcement_info_write(obj: crate::lightning::routing::gossip::NodeAnnouncementInfo) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a NodeAnnouncementInfo from a byte array, created by node_announcement_info_write
#[uniffi::export]
pub fn node_announcement_info_read(ser: Vec<u8>) -> Result<crate::lightning::routing::gossip::NodeAnnouncementInfo, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::routing::gossip::NodeAnnouncementInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::routing::gossip::NodeAnnouncementInfo::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Protocol features the node announced support for
#[uniffi::export]
pub fn node_announcement_info_features(this: crate::lightning::routing::gossip::NodeAnnouncementInfo) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
	let this_native = this.into_native();
	let mut ret = lightning::routing::gossip::NodeAnnouncementInfo::features(&this_native);
	std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
}

/// When the last known update to the node state was issued.
///
/// Value may or may not be a timestamp, depending on the policy of the origin node.
#[uniffi::export]
pub fn node_announcement_info_last_update(this: crate::lightning::routing::gossip::NodeAnnouncementInfo) -> u32 {
	let this_native = this.into_native();
	let mut ret = lightning::routing::gossip::NodeAnnouncementInfo::last_update(&this_native);
	ret
}

/// Color assigned to the node
#[uniffi::export]
pub fn node_announcement_info_rgb(this: crate::lightning::routing::gossip::NodeAnnouncementInfo) -> crate::custom_types::Bytes3 {
	let this_native = this.into_native();
	let mut ret = lightning::routing::gossip::NodeAnnouncementInfo::rgb(&this_native);
	crate::custom_types::Bytes3(ret)
}

/// Moniker assigned to the node.
///
/// May be invalid or malicious (eg control chars), should not be exposed to the user.
#[uniffi::export]
pub fn node_announcement_info_alias(this: crate::lightning::routing::gossip::NodeAnnouncementInfo) -> std::sync::Arc<crate::lightning::routing::gossip::NodeAlias> {
	let this_native = this.into_native();
	let mut ret = lightning::routing::gossip::NodeAnnouncementInfo::alias(&this_native);
	std::sync::Arc::new(crate::lightning::routing::gossip::NodeAlias { inner: std::sync::RwLock::new(Clone::clone(ret)) })
}

/// Internet-level addresses via which one can connect to the node
#[uniffi::export]
pub fn node_announcement_info_addresses(this: crate::lightning::routing::gossip::NodeAnnouncementInfo) -> Vec<crate::lightning::ln::msgs::SocketAddress> {
	let this_native = this.into_native();
	let mut ret = lightning::routing::gossip::NodeAnnouncementInfo::addresses(&this_native);
	ret.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect()
}

/// An initial announcement of the node
///
/// Not stored if contains excess data to prevent DoS.
#[uniffi::export]
pub fn node_announcement_info_announcement_message(this: crate::lightning::routing::gossip::NodeAnnouncementInfo) -> Option<std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>> {
	let this_native = this.into_native();
	let mut ret = lightning::routing::gossip::NodeAnnouncementInfo::announcement_message(&this_native);
	ret.map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::NodeAnnouncement { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
}

/// A user-defined name for a node, which may be used when displaying the node in a graph.
///
/// Since node aliases are provided by third parties, they are a potential avenue for injection
/// attacks. Care must be taken when processing.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct NodeAlias {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::gossip::NodeAlias>,
}
impl core::fmt::Debug for NodeAlias {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for NodeAlias {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for NodeAlias {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for NodeAlias {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl NodeAlias {
	/// Constructs a new NodeAlias given each field
	#[uniffi::constructor]
	pub fn new(a_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::routing::gossip::NodeAlias(
			a_arg.0,
		)) }
	}
	/// Serialize the NodeAlias object into a byte array which can be read by NodeAlias::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a NodeAlias from a byte array, created by NodeAlias::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::gossip::NodeAlias as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		crate::custom_types::Bytes32(*inner_val)
	}
	pub fn set_a(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().0 = val.0;
	}
	/// Creates a copy of this NodeAlias: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Details about a node in the network, known from the network announcement.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq)]
pub struct NodeInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::routing::gossip::NodeInfo>,
}
impl core::fmt::Debug for NodeInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for NodeInfo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for NodeInfo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl NodeInfo {
	/// Serialize the NodeInfo object into a byte array which can be read by NodeInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a NodeInfo from a byte array, created by NodeInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::routing::gossip::NodeInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// All valid channels a node has announced
	pub fn get_channels(&self) -> Vec<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channels;
		inner_val.iter().map(|inner_val| *inner_val).collect()
	}
	/// All valid channels a node has announced
	pub fn set_channels(&self, val: Vec<u64>) {
		self.inner.write().unwrap().channels = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// More information about a node from node_announcement.
	/// Optional because we store a Node entry after learning about it from
	/// a channel announcement, but before receiving a node announcement.
	///
	/// The returned value is a copy: changing it does not change this NodeInfo. To change this
	/// NodeInfo, pass the changed value to `set_announcement_info`.
	pub fn get_announcement_info(&self) -> Option<crate::lightning::routing::gossip::NodeAnnouncementInfo> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).announcement_info;
		inner_val.as_ref().map(|inner_val| crate::lightning::routing::gossip::NodeAnnouncementInfo::from_native(inner_val))
	}
	/// More information about a node from node_announcement.
	/// Optional because we store a Node entry after learning about it from
	/// a channel announcement, but before receiving a node announcement.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this NodeInfo.
	pub fn set_announcement_info(&self, val: Option<crate::lightning::routing::gossip::NodeAnnouncementInfo>) {
		self.inner.write().unwrap().announcement_info = val.map(|inner_arg| inner_arg.into_native());
	}
	/// Creates a copy of this NodeInfo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns whether the node has only announced Tor addresses.
	pub fn is_tor_only(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_tor_only();
		ret
	}
}
