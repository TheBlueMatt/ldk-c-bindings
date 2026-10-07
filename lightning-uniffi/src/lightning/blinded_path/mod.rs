// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Creating blinded paths and related utilities live here.
pub mod message;
pub mod payment;

/// The unblinded node in a blinded path.
#[derive(Clone, uniffi::Enum)]
pub enum IntroductionNode {
	/// The node id of the introduction node.
	NodeId(bitcoin::secp256k1::PublicKey),
	/// The short channel id of the channel leading to the introduction node. The [`Direction`]
	/// identifies which side of the channel is the introduction node.
	DirectedShortChannelId(crate::lightning::blinded_path::Direction, u64),
}
impl IntroductionNode {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::IntroductionNode) -> Self {
		match native {
			lightning::blinded_path::IntroductionNode::NodeId(orig_a, ..) => IntroductionNode::NodeId(Clone::clone(orig_a)),
			lightning::blinded_path::IntroductionNode::DirectedShortChannelId(orig_a, orig_b, ..) => IntroductionNode::DirectedShortChannelId(crate::lightning::blinded_path::Direction::from_native(orig_a), *orig_b),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of IntroductionNode are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::blinded_path::IntroductionNode {
		match self {
			IntroductionNode::NodeId(orig_a) => lightning::blinded_path::IntroductionNode::NodeId(orig_a),
			IntroductionNode::DirectedShortChannelId(orig_a, orig_b) => lightning::blinded_path::IntroductionNode::DirectedShortChannelId(orig_a.into_native(), orig_b),
		}
	}
}

/// The side of a channel that is the [`IntroductionNode`] in a blinded path. [BOLT 7] defines which
/// nodes is which in the [`ChannelAnnouncement`] message.
///
/// [BOLT 7]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-channel_announcement-message
/// [`ChannelAnnouncement`]: crate::ln::msgs::ChannelAnnouncement
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Direction {
	/// The lesser node id when compared lexicographically in ascending order.
	NodeOne,
	/// The greater node id when compared lexicographically in ascending order.
	NodeTwo,
}
impl Direction {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::Direction) -> Self {
		match native {
			lightning::blinded_path::Direction::NodeOne => Direction::NodeOne,
			lightning::blinded_path::Direction::NodeTwo => Direction::NodeTwo,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Direction are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::blinded_path::Direction {
		match self {
			Direction::NodeOne => lightning::blinded_path::Direction::NodeOne,
			Direction::NodeTwo => lightning::blinded_path::Direction::NodeTwo,
		}
	}
}

/// An interface for looking up the node id of a channel counterparty for the purpose of forwarding
/// an [`OnionMessage`].
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[uniffi::export(with_foreign)]
pub trait NodeIdLookUp: Send + Sync {
	/// Returns the node id of the forwarding node's channel counterparty with `short_channel_id`.
	///
	/// Here, the forwarding node is referring to the node of the [`OnionMessenger`] parameterized
	/// by the [`NodeIdLookUp`] and the counterparty to one of that node's peers.
	///
	/// [`OnionMessenger`]: crate::onion_message::messenger::OnionMessenger
	fn next_node_id(&self, short_channel_id: u64) -> Option<bitcoin::secp256k1::PublicKey>;
}

/// A holder for a (possibly foreign-language) implementation of NodeIdLookUp,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct NodeIdLookUpAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn NodeIdLookUp>,
}
impl lightning::blinded_path::NodeIdLookUp for NodeIdLookUpAdapter {
	fn next_node_id(&self, short_channel_id: u64) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut ret = self.inner.next_node_id(short_channel_id);
		ret.map(|inner_arg| inner_arg)
	}
}

/// A [`NodeIdLookUp`] that always returns `None`.
#[derive(uniffi::Object)]
pub struct EmptyNodeIdLookUp {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::EmptyNodeIdLookUp>,
}
#[uniffi::export]
impl EmptyNodeIdLookUp {
	/// Constructs a new EmptyNodeIdLookUp given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::EmptyNodeIdLookUp {
		}) }
	}
}

/// EmptyNodeIdLookUp can be used directly anywhere an implementation of NodeIdLookUp is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl NodeIdLookUp for EmptyNodeIdLookUp {
	fn next_node_id(&self, short_channel_id: u64) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut ret = lightning::blinded_path::NodeIdLookUp::next_node_id(&*self.inner.read().unwrap(), short_channel_id);
		ret.map(|inner_ret| inner_ret)
	}
}
/// A EmptyNodeIdLookUp used (natively, as a default) as an implementation of NodeIdLookUp
pub struct EmptyNodeIdLookUpAsNodeIdLookUp {
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::EmptyNodeIdLookUp>,
}
impl NodeIdLookUp for EmptyNodeIdLookUpAsNodeIdLookUp {
	fn next_node_id(&self, short_channel_id: u64) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut ret = lightning::blinded_path::NodeIdLookUp::next_node_id(&*self.inner.read().unwrap(), short_channel_id);
		ret.map(|inner_ret| inner_ret)
	}
}

/// An encrypted payload and node id corresponding to a hop in a payment or onion message path, to
/// be encoded in the sender's onion packet. These hops cannot be identified by outside observers
/// and thus can be used to hide the identity of the recipient.
#[derive(uniffi::Object)]
pub struct BlindedHop {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::BlindedHop>,
}
#[uniffi::export]
impl BlindedHop {
	/// Constructs a new BlindedHop given each field
	#[uniffi::constructor]
	pub fn new(blinded_node_id_arg: bitcoin::secp256k1::PublicKey, encrypted_payload_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::BlindedHop {
			blinded_node_id: blinded_node_id_arg,
			encrypted_payload: encrypted_payload_arg,
		}) }
	}
	/// Serialize the BlindedHop object into a byte array which can be read by BlindedHop::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlindedHop from a byte array, created by BlindedHop::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::BlindedHop as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BlindedHop { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The blinded node id of this hop in a blinded path.
	pub fn get_blinded_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.blinded_node_id;
		Clone::clone(inner_val)
	}
	/// The blinded node id of this hop in a blinded path.
	pub fn set_blinded_node_id(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().blinded_node_id = val;
	}
	/// The encrypted payload intended for this hop in a blinded path.
	pub fn get_encrypted_payload(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.encrypted_payload;
		inner_val.clone()
	}
	/// The encrypted payload intended for this hop in a blinded path.
	pub fn set_encrypted_payload(&self, val: Vec<u8>) {
		self.inner.write().unwrap().encrypted_payload = val;
	}
}
