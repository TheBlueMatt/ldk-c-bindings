// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and methods for constructing [`BlindedMessagePath`]s to send a message over.

/// A blinded path to be used for sending or receiving a message, hiding the identity of the
/// recipient.
#[derive(uniffi::Object)]
pub struct BlindedMessagePath {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::message::BlindedMessagePath,
}
#[uniffi::export]
impl BlindedMessagePath {
	/// Serialize the BlindedMessagePath object into a byte array which can be read by BlindedMessagePath::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a BlindedMessagePath from a byte array, created by BlindedMessagePath::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::message::BlindedMessagePath as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BlindedMessagePath { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The [`IntroductionNode`] of the blinded path.
	pub fn introduction_node(&self) -> std::sync::Arc<crate::lightning::blinded_path::IntroductionNode> {
		let mut ret = self.inner.introduction_node();
		std::sync::Arc::new(crate::lightning::blinded_path::IntroductionNode { inner: Clone::clone(ret) })
	}
	/// Used by the [`IntroductionNode`] to decrypt its [`encrypted_payload`] to forward the message.
	///
	/// [`encrypted_payload`]: BlindedHop::encrypted_payload
	pub fn blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.inner.blinding_point();
		ret
	}
	/// Creates a new [`BlindedMessagePath`] from its constituent parts.
	///
	/// Useful when you need to reconstruct a blinded path from previously serialized components.
	///
	/// Parameters:
	/// * `introduction_node_id`: The public key of the introduction node in the path
	/// * `blinding_point`: The public key used for blinding the path
	/// * `blinded_hops`: The encrypted routing information for each hop in the path
	#[uniffi::constructor]
	pub fn from_blinded_path(introduction_node_id: bitcoin::secp256k1::PublicKey, blinding_point: bitcoin::secp256k1::PublicKey, blinded_hops: Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>>) -> Self {
		let mut ret = lightning::blinded_path::message::BlindedMessagePath::from_blinded_path(introduction_node_id, blinding_point, blinded_hops.into_iter().map(|inner_arg| Clone::clone(&inner_arg.inner)).collect());
		Self { inner: ret }
	}
}

/// The next hop to forward an onion message along its path.
///
/// Note that payment blinded paths always specify their next hop using an explicit node id.
#[derive(uniffi::Object)]
pub struct NextMessageHop {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::message::NextMessageHop,
}

/// An intermediate node, and possibly a short channel id leading to the next node.
///
/// Note:
/// [`MessageForwardNode`] must represent a node that supports [`supports_onion_messages`]
/// in order to be included in valid blinded paths for onion messaging.
///
/// [`supports_onion_messages`]: crate::types::features::Features::supports_onion_messages
#[derive(uniffi::Object)]
pub struct MessageForwardNode {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::message::MessageForwardNode,
}
#[uniffi::export]
impl MessageForwardNode {
	/// Constructs a new MessageForwardNode given each field
	#[uniffi::constructor]
	pub fn new(node_id_arg: bitcoin::secp256k1::PublicKey, short_channel_id_arg: Option<u64>) -> Self {
		Self { inner: lightning::blinded_path::message::MessageForwardNode {
			node_id: node_id_arg,
			short_channel_id: short_channel_id_arg.map(|inner_arg| inner_arg),
		} }
	}
	/// This node's pubkey.
	pub fn get_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.node_id;
		Clone::clone(inner_val)
	}
	/// The channel between `node_id` and the next hop. If set, the constructed [`BlindedHop`]'s
	/// `encrypted_payload` will use this instead of the next [`MessageForwardNode::node_id`] for a
	/// more compact representation.
	pub fn get_short_channel_id(&self) -> Option<u64> {
		let inner_val = &self.inner.short_channel_id;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
}

/// Additional data included by the recipient in a [`BlindedMessagePath`].
///
/// This data is encrypted by the recipient and will be given to the corresponding message handler
/// when handling a message sent over the [`BlindedMessagePath`]. The recipient can use this data to
/// authenticate the message or for further processing if needed.
#[derive(uniffi::Object)]
pub struct MessageContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::message::MessageContext,
}
#[uniffi::export]
impl MessageContext {
	/// Serialize the MessageContext object into a byte array which can be read by MessageContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a MessageContext from a byte array, created by MessageContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::message::MessageContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(MessageContext { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Contains data specific to an [`OffersMessage`].
///
/// [`OffersMessage`]: crate::onion_message::offers::OffersMessage
#[derive(uniffi::Object)]
pub struct OffersContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::message::OffersContext,
}
#[uniffi::export]
impl OffersContext {
	/// Serialize the OffersContext object into a byte array which can be read by OffersContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a OffersContext from a byte array, created by OffersContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::message::OffersContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(OffersContext { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Contains data specific to an [`AsyncPaymentsMessage`].
///
/// [`AsyncPaymentsMessage`]: crate::onion_message::async_payments::AsyncPaymentsMessage
#[derive(uniffi::Object)]
pub struct AsyncPaymentsContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::message::AsyncPaymentsContext,
}
#[uniffi::export]
impl AsyncPaymentsContext {
	/// Serialize the AsyncPaymentsContext object into a byte array which can be read by AsyncPaymentsContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a AsyncPaymentsContext from a byte array, created by AsyncPaymentsContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::message::AsyncPaymentsContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(AsyncPaymentsContext { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Contains a simple nonce for use in a blinded path's context.
///
/// Such a context is required when receiving a [`DNSSECProof`] message.
///
/// [`DNSSECProof`]: crate::onion_message::dns_resolution::DNSSECProof
#[derive(uniffi::Object)]
pub struct DNSResolverContext {
	/// The underlying native Rust object
	pub(crate) inner: lightning::blinded_path::message::DNSResolverContext,
}
#[uniffi::export]
impl DNSResolverContext {
	/// Constructs a new DNSResolverContext given each field
	#[uniffi::constructor]
	pub fn new(nonce_arg: Vec<u8>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::blinded_path::message::DNSResolverContext {
			nonce: nonce_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
		} })
	}
	/// Serialize the DNSResolverContext object into a byte array which can be read by DNSResolverContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a DNSResolverContext from a byte array, created by DNSResolverContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::message::DNSResolverContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(DNSResolverContext { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// A nonce which uniquely describes a DNS resolution, useful for looking up metadata about the
	/// request.
	pub fn get_nonce(&self) -> Vec<u8> {
		let inner_val = &self.inner.nonce;
		inner_val.to_vec()
	}
}
