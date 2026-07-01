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
pub struct NodeId {
	/// The underlying native Rust object
	pub(crate) inner: lightning::routing::gossip::NodeId,
}
#[uniffi::export]
impl NodeId {
	/// Serialize the NodeId object into a byte array which can be read by NodeId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a NodeId from a byte array, created by NodeId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::routing::gossip::NodeId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(NodeId { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Create a new NodeId from a public key
	#[uniffi::constructor]
	pub fn from_pubkey(pubkey: bitcoin::secp256k1::PublicKey) -> Self {
		let mut ret = lightning::routing::gossip::NodeId::from_pubkey(&pubkey);
		Self { inner: ret }
	}
	/// Create a new NodeId from a slice of bytes
	#[uniffi::constructor]
	pub fn from_slice(bytes: Vec<u8>) -> Result<Self, crate::LdkError> {
		let mut ret = lightning::routing::gossip::NodeId::from_slice(&bytes);
		match ret {
			Ok(res) => Ok(Self { inner: res }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Get the public key as an array from this NodeId
	pub fn as_array(&self) -> Vec<u8> {
		let mut ret = self.inner.as_array();
		ret.to_vec()
	}
	/// Get the public key from this NodeId
	pub fn as_pubkey(&self) -> Result<bitcoin::secp256k1::PublicKey, crate::LdkError> {
		let mut ret = self.inner.as_pubkey();
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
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

/// Details about one direction of a channel as received within a [`ChannelUpdate`].
#[derive(uniffi::Object)]
pub struct ChannelUpdateInfo {
	/// The underlying native Rust object
	pub(crate) inner: lightning::routing::gossip::ChannelUpdateInfo,
}
#[uniffi::export]
impl ChannelUpdateInfo {
	/// Constructs a new ChannelUpdateInfo given each field
	#[uniffi::constructor]
	pub fn new(htlc_minimum_msat_arg: u64, htlc_maximum_msat_arg: u64, fees_arg: std::sync::Arc<crate::lightning_types::routing::RoutingFees>, last_update_arg: u32, cltv_expiry_delta_arg: u16, enabled_arg: bool, last_update_message_arg: Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>>) -> Self {
		Self { inner: lightning::routing::gossip::ChannelUpdateInfo {
			htlc_minimum_msat: htlc_minimum_msat_arg,
			htlc_maximum_msat: htlc_maximum_msat_arg,
			fees: Clone::clone(&fees_arg.inner),
			last_update: last_update_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
			enabled: enabled_arg,
			last_update_message: last_update_message_arg.map(|inner_arg| Clone::clone(&inner_arg.inner)),
		} }
	}
	/// Serialize the ChannelUpdateInfo object into a byte array which can be read by ChannelUpdateInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ChannelUpdateInfo from a byte array, created by ChannelUpdateInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::routing::gossip::ChannelUpdateInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ChannelUpdateInfo { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The minimum value, which must be relayed to the next hop via the channel
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_val = &self.inner.htlc_minimum_msat;
		*inner_val
	}
	/// The maximum value which may be relayed to the next hop via the channel.
	pub fn get_htlc_maximum_msat(&self) -> u64 {
		let inner_val = &self.inner.htlc_maximum_msat;
		*inner_val
	}
	/// Fees charged when the channel is used for routing
	pub fn get_fees(&self) -> std::sync::Arc<crate::lightning_types::routing::RoutingFees> {
		let inner_val = &self.inner.fees;
		std::sync::Arc::new(crate::lightning_types::routing::RoutingFees { inner: Clone::clone(inner_val) })
	}
	/// When the last update to the channel direction was issued.
	/// Value is opaque, as set in the announcement.
	pub fn get_last_update(&self) -> u32 {
		let inner_val = &self.inner.last_update;
		*inner_val
	}
	/// The difference in CLTV values that you must have when routing through this channel.
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_val = &self.inner.cltv_expiry_delta;
		*inner_val
	}
	/// Whether the channel can be currently used for payments (in this one direction).
	pub fn get_enabled(&self) -> bool {
		let inner_val = &self.inner.enabled;
		*inner_val
	}
	/// Most recent update for the channel received from the network
	/// Mostly redundant with the data we store in fields explicitly.
	/// Everything else is useful only for sending out for initial routing sync.
	/// Not stored if contains excess data to prevent DoS.
	pub fn get_last_update_message(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>> {
		let inner_val = &self.inner.last_update_message;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: Clone::clone(inner_val) }))
	}
}

/// Details about a channel (both directions).
/// Received within a channel announcement.
#[derive(uniffi::Object)]
pub struct ChannelInfo {
	/// The underlying native Rust object
	pub(crate) inner: lightning::routing::gossip::ChannelInfo,
}
#[uniffi::export]
impl ChannelInfo {
	/// Serialize the ChannelInfo object into a byte array which can be read by ChannelInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ChannelInfo from a byte array, created by ChannelInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::routing::gossip::ChannelInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ChannelInfo { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Source node of the first direction of a channel
	pub fn get_node_one(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_val = &self.inner.node_one;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: Clone::clone(inner_val) })
	}
	/// Source node of the second direction of a channel
	pub fn get_node_two(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_val = &self.inner.node_two;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: Clone::clone(inner_val) })
	}
	/// The channel capacity as seen on-chain, if chain lookup is available.
	pub fn get_capacity_sats(&self) -> Option<u64> {
		let inner_val = &self.inner.capacity_sats;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Details about the first direction of a channel
	pub fn get_one_to_two(&self) -> Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelUpdateInfo>> {
		let inner_val = &self.inner.one_to_two;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::ChannelUpdateInfo { inner: Clone::clone(inner_val) }))
	}
	/// Details about the second direction of a channel
	pub fn get_two_to_one(&self) -> Option<std::sync::Arc<crate::lightning::routing::gossip::ChannelUpdateInfo>> {
		let inner_val = &self.inner.two_to_one;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::ChannelUpdateInfo { inner: Clone::clone(inner_val) }))
	}
	/// An initial announcement of the channel
	/// Mostly redundant with the data we store in fields explicitly.
	/// Everything else is useful only for sending out for initial routing sync.
	/// Not stored if contains excess data to prevent DoS.
	pub fn get_announcement_message(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>> {
		let inner_val = &self.inner.announcement_message;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelAnnouncement { inner: Clone::clone(inner_val) }))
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

/// Non-relayable information received in the latest node_announcement from this node.
#[derive(uniffi::Object)]
pub struct NodeAnnouncementDetails {
	/// The underlying native Rust object
	pub(crate) inner: lightning::routing::gossip::NodeAnnouncementDetails,
}
#[uniffi::export]
impl NodeAnnouncementDetails {
	/// When the last known update to the node state was issued.
	/// Value is opaque, as set in the announcement.
	pub fn get_last_update(&self) -> u32 {
		let inner_val = &self.inner.last_update;
		*inner_val
	}
	/// Color assigned to the node
	pub fn get_rgb(&self) -> Vec<u8> {
		let inner_val = &self.inner.rgb;
		inner_val.to_vec()
	}
	/// Moniker assigned to the node.
	/// May be invalid or malicious (eg control chars),
	/// should not be exposed to the user.
	pub fn get_alias(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeAlias> {
		let inner_val = &self.inner.alias;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeAlias { inner: Clone::clone(inner_val) })
	}
	/// Internet-level addresses via which one can connect to the node
	pub fn get_addresses(&self) -> Vec<crate::lightning::ln::msgs::SocketAddress> {
		let inner_val = &self.inner.addresses;
		inner_val.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect()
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
			lightning::routing::gossip::NodeAnnouncementInfo::Relayed(orig_a, ..) => NodeAnnouncementInfo::Relayed(std::sync::Arc::new(crate::lightning::ln::msgs::NodeAnnouncement { inner: Clone::clone(orig_a) })),
			lightning::routing::gossip::NodeAnnouncementInfo::Local(orig_a, ..) => NodeAnnouncementInfo::Local(std::sync::Arc::new(crate::lightning::routing::gossip::NodeAnnouncementDetails { inner: Clone::clone(orig_a) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of NodeAnnouncementInfo are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::routing::gossip::NodeAnnouncementInfo {
		match self {
			NodeAnnouncementInfo::Relayed(orig_a) => lightning::routing::gossip::NodeAnnouncementInfo::Relayed(Clone::clone(&orig_a.inner)),
			NodeAnnouncementInfo::Local(orig_a) => lightning::routing::gossip::NodeAnnouncementInfo::Local(Clone::clone(&orig_a.inner)),
		}
	}
}

/// A user-defined name for a node, which may be used when displaying the node in a graph.
///
/// Since node aliases are provided by third parties, they are a potential avenue for injection
/// attacks. Care must be taken when processing.
#[derive(uniffi::Object)]
pub struct NodeAlias {
	/// The underlying native Rust object
	pub(crate) inner: lightning::routing::gossip::NodeAlias,
}
#[uniffi::export]
impl NodeAlias {
	/// Constructs a new NodeAlias given each field
	#[uniffi::constructor]
	pub fn new(a_arg: Vec<u8>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::routing::gossip::NodeAlias(
			a_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
		) })
	}
	/// Serialize the NodeAlias object into a byte array which can be read by NodeAlias::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a NodeAlias from a byte array, created by NodeAlias::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::routing::gossip::NodeAlias as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(NodeAlias { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	pub fn get_a(&self) -> Vec<u8> {
		let inner_val = &self.inner.0;
		inner_val.to_vec()
	}
}

/// Details about a node in the network, known from the network announcement.
#[derive(uniffi::Object)]
pub struct NodeInfo {
	/// The underlying native Rust object
	pub(crate) inner: lightning::routing::gossip::NodeInfo,
}
#[uniffi::export]
impl NodeInfo {
	/// Serialize the NodeInfo object into a byte array which can be read by NodeInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a NodeInfo from a byte array, created by NodeInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::routing::gossip::NodeInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(NodeInfo { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// All valid channels a node has announced
	pub fn get_channels(&self) -> Vec<u64> {
		let inner_val = &self.inner.channels;
		inner_val.iter().map(|inner_val| *inner_val).collect()
	}
	/// More information about a node from node_announcement.
	/// Optional because we store a Node entry after learning about it from
	/// a channel announcement, but before receiving a node announcement.
	pub fn get_announcement_info(&self) -> Option<crate::lightning::routing::gossip::NodeAnnouncementInfo> {
		let inner_val = &self.inner.announcement_info;
		inner_val.as_ref().map(|inner_val| crate::lightning::routing::gossip::NodeAnnouncementInfo::from_native(inner_val))
	}
	/// Returns whether the node has only announced Tor addresses.
	pub fn is_tor_only(&self) -> bool {
		let mut ret = self.inner.is_tor_only();
		ret
	}
}
