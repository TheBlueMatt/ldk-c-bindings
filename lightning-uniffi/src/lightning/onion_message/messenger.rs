// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! LDK sends, receives, and forwards onion messages via this [`OnionMessenger`], which lives here,
//! as well as various types, traits, and utilities that it uses.

/// The `Responder` struct creates an appropriate [`ResponseInstruction`] for responding to a
/// message.
#[derive(uniffi::Object)]
pub struct Responder {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::Responder>,
}
#[uniffi::export]
impl Responder {
	/// Serialize the Responder object into a byte array which can be read by Responder::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Responder from a byte array, created by Responder::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::onion_message::messenger::Responder as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Responder { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Creates a [`ResponseInstruction`] for responding without including a reply path.
	///
	/// Use when the recipient doesn't need to send back a reply to us.
	pub fn respond(&self) -> std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.respond();
		std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(ret) })
	}
	/// Creates a [`ResponseInstruction`] for responding including a reply path.
	///
	/// Use when the recipient needs to send back a reply to us.
	pub fn respond_with_reply_path(&self, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>) -> std::sync::Arc<crate::lightning::onion_message::messenger::ResponseInstruction> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.respond_with_reply_path({ let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(ret) })
	}
}

/// Instructions for how and where to send the response to an onion message.
#[derive(uniffi::Object)]
pub struct ResponseInstruction {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::ResponseInstruction>,
}
#[uniffi::export]
impl ResponseInstruction {
	/// Converts this [`ResponseInstruction`] into a [`MessageSendInstructions`] so that it can be
	/// used to send the response via a normal message sending method.
	pub fn into_instructions(&self) -> std::sync::Arc<crate::lightning::onion_message::messenger::MessageSendInstructions> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_instructions();
		std::sync::Arc::new(crate::lightning::onion_message::messenger::MessageSendInstructions { inner: std::sync::RwLock::new(ret) })
	}
}

/// Instructions for how and where to send a message.
#[derive(uniffi::Object)]
pub struct MessageSendInstructions {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::MessageSendInstructions>,
}

/// A trait defining behavior for routing an [`OnionMessage`].
#[uniffi::export(with_foreign)]
pub trait MessageRouter: Send + Sync {
	/// Returns a route for sending an [`OnionMessage`] to the given [`Destination`].
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError>;
	/// Creates [`BlindedMessagePath`]s to the `recipient` node. The nodes in `peers` are assumed to
	/// be direct peers with the `recipient`.
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of MessageRouter,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct MessageRouterAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn MessageRouter>,
}
impl lightning::onion_message::messenger::MessageRouter for MessageRouterAdapter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: lightning::onion_message::messenger::Destination) -> Result<lightning::onion_message::messenger::OnionMessagePath, ()> {
		let mut ret = self.inner.find_path(sender, peers.into_iter().map(|inner_ret| inner_ret).collect(), crate::lightning::onion_message::messenger::Destination::from_native(&destination));
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(_) => Err(()),
		}
	}
	fn create_blinded_paths<T: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification>(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: lightning::sign::ReceiveAuthKey, context: lightning::blinded_path::message::MessageContext, peers: Vec<lightning::blinded_path::message::MessageForwardNode>, secp_ctx: &bitcoin::secp256k1::Secp256k1<T>) -> Result<Vec<lightning::blinded_path::message::BlindedMessagePath>, ()> {
		let mut ret = self.inner.create_blinded_paths(recipient, std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: std::sync::RwLock::new(local_node_receive_key) }), std::sync::Arc::new(crate::lightning::blinded_path::message::MessageContext { inner: std::sync::RwLock::new(context) }), peers.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::MessageForwardNode { inner: std::sync::RwLock::new(inner_ret) })).collect());
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect()),
			Err(_) => Err(()),
		}
	}
}

/// A [`MessageRouter`] that can only route to a directly connected [`Destination`].
///
/// [`DefaultMessageRouter`] constructs compact [`BlindedMessagePath`]s on a best-effort basis.
/// That is, if appropriate SCID information is available for the intermediate peers, it will
/// default to creating compact paths.
///
/// # Compact Blinded Paths
///
/// Compact blinded paths use short channel IDs (SCIDs) instead of pubkeys, resulting in smaller
/// serialization. This is particularly useful when encoding data into space-constrained formats
/// such as QR codes. The SCID is communicated via a [`MessageForwardNode`], but may be `None`
/// to allow for graceful degradation.
///
/// **Note:**
/// If any SCID in the blinded path becomes invalid, the entire compact blinded path may fail to route.
/// For the immediate hop, this can happen if the corresponding channel is closed.
/// For other intermediate hops, it can happen if the channel is closed or modified (e.g., due to splicing).
///
/// # Privacy
///
/// Creating [`BlindedMessagePath`]s may affect privacy since, if a suitable path cannot be found,
/// it will create a one-hop path using the recipient as the introduction node if it is an announced
/// node. Otherwise, there is no way to find a path to the introduction node in order to send a
/// message, and thus an `Err` is returned.
#[derive(uniffi::Object)]
pub struct DefaultMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::DefaultMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>,
}
#[uniffi::export]
impl DefaultMessageRouter {
	/// Creates a [`DefaultMessageRouter`] using the given [`NetworkGraph`].
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::onion_message::messenger::DefaultMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>::new(std::sync::Arc::clone(&network_graph.inner), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }));
		Self { inner: std::sync::Arc::new(ret) }
	}
}

/// DefaultMessageRouter can be used directly anywhere an implementation of MessageRouter is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl MessageRouter for DefaultMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner, sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner, recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// This message router is similar to [`DefaultMessageRouter`], but it always creates
/// full-length blinded paths, using the peer's [`NodeId`].
///
/// This message router can only route to a directly connected [`Destination`].
///
/// # Privacy
///
/// Creating [`BlindedMessagePath`]s may affect privacy since, if a suitable path cannot be found,
/// it will create a one-hop path using the recipient as the introduction node if it is an announced
/// node. Otherwise, there is no way to find a path to the introduction node in order to send a
/// message, and thus an `Err` is returned.
#[derive(uniffi::Object)]
pub struct NodeIdMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::onion_message::messenger::NodeIdMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>,
}
#[uniffi::export]
impl NodeIdMessageRouter {
	/// Creates a [`NodeIdMessageRouter`] using the given [`NetworkGraph`].
	#[uniffi::constructor]
	pub fn new(network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Self {
		let mut ret = <lightning::onion_message::messenger::NodeIdMessageRouter<std::sync::Arc<lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>>>::new(std::sync::Arc::clone(&network_graph.inner), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }));
		Self { inner: std::sync::Arc::new(ret) }
	}
}

/// NodeIdMessageRouter can be used directly anywhere an implementation of MessageRouter is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl MessageRouter for NodeIdMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner, sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner, recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// A special [`MessageRouter`] that performs no routing and does not create blinded paths.
/// Its purpose is to enable the creation of [`Offer`]s and [`Refund`]s without blinded paths,
/// where the user's `node_id` is used directly as the [`Destination`].
///
/// # Note
/// [`NullMessageRouter`] **must not** be used as the type parameter for [`ChannelManager`],
/// since [`ChannelManager`] requires a functioning [`MessageRouter`] to create blinded paths,
/// which are necessary for constructing reply paths in onion message communication.
/// However, [`NullMessageRouter`] *can* still be passed as an argument to [`ChannelManager`]
/// methods that accepts a [`MessageRouter`], such as [`ChannelManager::create_offer_builder_using_router`],
/// when blinded paths are not needed.
///
/// [`Offer`]: crate::offers::offer::Offer
/// [`Refund`]: crate::offers::refund::Refund
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
/// [`ChannelManager::create_offer_builder_using_router`]: crate::ln::channelmanager::ChannelManager::create_offer_builder_using_router
#[derive(uniffi::Object)]
pub struct NullMessageRouter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::NullMessageRouter>,
}

/// NullMessageRouter can be used directly anywhere an implementation of MessageRouter is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl MessageRouter for NullMessageRouter {
	fn find_path(&self, sender: bitcoin::secp256k1::PublicKey, peers: Vec<bitcoin::secp256k1::PublicKey>, destination: crate::lightning::onion_message::messenger::Destination) -> Result<std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessagePath>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::find_path(&*self.inner.read().unwrap(), sender, peers.into_iter().map(|inner_arg| inner_arg).collect(), destination.into_native());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::onion_message::messenger::OnionMessagePath { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn create_blinded_paths(&self, recipient: bitcoin::secp256k1::PublicKey, local_node_receive_key: std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>, context: std::sync::Arc<crate::lightning::blinded_path::message::MessageContext>, peers: Vec<std::sync::Arc<crate::lightning::blinded_path::message::MessageForwardNode>>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = lightning::onion_message::messenger::MessageRouter::create_blinded_paths(&*self.inner.read().unwrap(), recipient, { let inner_lock = local_node_receive_key.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) }, peers.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// A path for sending an [`OnionMessage`].
#[derive(uniffi::Object)]
pub struct OnionMessagePath {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::OnionMessagePath>,
}
#[uniffi::export]
impl OnionMessagePath {
	/// Constructs a new OnionMessagePath given each field
	#[uniffi::constructor]
	pub fn new(intermediate_nodes_arg: Vec<bitcoin::secp256k1::PublicKey>, destination_arg: crate::lightning::onion_message::messenger::Destination, first_node_addresses_arg: Vec<crate::lightning::ln::msgs::SocketAddress>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: std::sync::RwLock::new(lightning::onion_message::messenger::OnionMessagePath {
			intermediate_nodes: intermediate_nodes_arg.into_iter().map(|inner_arg| inner_arg).collect(),
			destination: destination_arg.into_native(),
			first_node_addresses: first_node_addresses_arg.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).collect::<Result<Vec<_>, crate::LdkError>>()?,
		}) })
	}
	/// Nodes on the path between the sender and the destination.
	pub fn get_intermediate_nodes(&self) -> Vec<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.intermediate_nodes;
		inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// Nodes on the path between the sender and the destination.
	pub fn set_intermediate_nodes(&self, val: Vec<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().intermediate_nodes = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// The recipient of the message.
	pub fn get_destination(&self) -> crate::lightning::onion_message::messenger::Destination {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.destination;
		crate::lightning::onion_message::messenger::Destination::from_native(inner_val)
	}
	/// The recipient of the message.
	pub fn set_destination(&self, val: crate::lightning::onion_message::messenger::Destination) {
		self.inner.write().unwrap().destination = val.into_native();
	}
	/// Addresses that may be used to connect to [`OnionMessagePath::first_node`].
	///
	/// Only needs to be filled in if a connection to the node is required and it is not a known peer.
	/// [`OnionMessenger`] may use this to initiate such a connection.
	pub fn get_first_node_addresses(&self) -> Vec<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.first_node_addresses;
		inner_val.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect()
	}
	/// Addresses that may be used to connect to [`OnionMessagePath::first_node`].
	///
	/// Only needs to be filled in if a connection to the node is required and it is not a known peer.
	/// [`OnionMessenger`] may use this to initiate such a connection.
	pub fn set_first_node_addresses(&self, val: Vec<crate::lightning::ln::msgs::SocketAddress>) -> Result<(), crate::LdkError> {
		self.inner.write().unwrap().first_node_addresses = val.into_iter().map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).collect::<Result<Vec<_>, crate::LdkError>>()?;
		Ok(())
	}
	/// Returns the first node in the path.
	pub fn first_node(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.first_node();
		ret.map(|inner_ret| inner_ret)
	}
}

/// The destination of an onion message.
#[derive(Clone, uniffi::Enum)]
pub enum Destination {
	/// We're sending this onion message to a node.
	Node(bitcoin::secp256k1::PublicKey),
	/// We're sending this onion message to a blinded path.
	BlindedPath(std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>),
}
impl Destination {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::messenger::Destination) -> Self {
		match native {
			lightning::onion_message::messenger::Destination::Node(orig_a, ..) => Destination::Node(Clone::clone(orig_a)),
			lightning::onion_message::messenger::Destination::BlindedPath(orig_a, ..) => Destination::BlindedPath(std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Destination are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::messenger::Destination {
		match self {
			Destination::Node(orig_a) => lightning::onion_message::messenger::Destination::Node(orig_a),
			Destination::BlindedPath(orig_a) => lightning::onion_message::messenger::Destination::BlindedPath({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Result of successfully [sending an onion message].
///
/// [sending an onion message]: OnionMessenger::send_onion_message
#[derive(Clone, uniffi::Enum)]
pub enum SendSuccess {
	/// The message was buffered and will be sent once it is processed by
	/// [`OnionMessageHandler::next_onion_message_for_peer`].
	Buffered,
	/// The message was buffered and will be sent once the node is connected as a peer and it is
	/// processed by [`OnionMessageHandler::next_onion_message_for_peer`].
	BufferedAwaitingConnection(bitcoin::secp256k1::PublicKey),
}
impl SendSuccess {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::onion_message::messenger::SendSuccess) -> Self {
		match native {
			lightning::onion_message::messenger::SendSuccess::Buffered => SendSuccess::Buffered,
			lightning::onion_message::messenger::SendSuccess::BufferedAwaitingConnection(orig_a, ..) => SendSuccess::BufferedAwaitingConnection(Clone::clone(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SendSuccess are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::onion_message::messenger::SendSuccess {
		match self {
			SendSuccess::Buffered => lightning::onion_message::messenger::SendSuccess::Buffered,
			SendSuccess::BufferedAwaitingConnection(orig_a) => lightning::onion_message::messenger::SendSuccess::BufferedAwaitingConnection(orig_a),
		}
	}
}

/// Errors that may occur when [sending an onion message].
///
/// [sending an onion message]: OnionMessenger::send_onion_message
#[derive(uniffi::Object)]
pub struct SendError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::onion_message::messenger::SendError>,
}
