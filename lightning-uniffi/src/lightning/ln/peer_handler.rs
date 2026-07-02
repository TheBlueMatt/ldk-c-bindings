// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Top level peer message handling and socket handling logic lives here.
//!
//! Instead of actually servicing sockets ourselves we require that you implement the
//! SocketDescriptor interface and use that to receive actions which you should perform on the
//! socket, and call into PeerManager with bytes read from the socket. The PeerManager will then
//! call into the provided message handlers (probably a ChannelManager and P2PGossipSync) with
//! messages they should handle, and encoding/sending response messages.

/// A dummy struct which implements `RoutingMessageHandler` without storing any routing information
/// or doing any processing. You can provide one of these as the route_handler in a MessageHandler.
#[derive(uniffi::Object)]
pub struct IgnoringMessageHandler {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::IgnoringMessageHandler>,
}

/// A dummy struct which implements `ChannelMessageHandler` without having any channels.
/// You can provide one of these as the route_handler in a MessageHandler.
#[derive(uniffi::Object)]
pub struct ErroringMessageHandler {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::ErroringMessageHandler>,
}
#[uniffi::export]
impl ErroringMessageHandler {
	/// Constructs a new ErroringMessageHandler
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = <lightning::ln::peer_handler::ErroringMessageHandler>::new();
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// Provides an object which can be used to send data to and which uniquely identifies a connection
/// to a remote host. You will need to be able to generate multiple of these which meet Eq and
/// implement Hash to meet the PeerManager API.
///
/// For efficiency, [`Clone`] should be relatively cheap for this type.
///
/// Two descriptors may compare equal (by [`cmp::Eq`] and [`hash::Hash`]) as long as the original
/// has been disconnected, the [`PeerManager`] has been informed of the disconnection (either by it
/// having triggered the disconnection or a call to [`PeerManager::socket_disconnected`]), and no
/// further calls to the [`PeerManager`] related to the original socket occur. This allows you to
/// use a file descriptor for your SocketDescriptor directly, however for simplicity you may wish
/// to simply use another value which is guaranteed to be globally unique instead.
#[uniffi::export(with_foreign)]
pub trait SocketDescriptor: Send + Sync {
	/// Attempts to send some data from the given slice to the peer.
	///
	/// Returns the amount of data which was sent, possibly 0 if the socket has since disconnected.
	/// Note that in the disconnected case, [`PeerManager::socket_disconnected`] must still be
	/// called and further write attempts may occur until that time.
	///
	/// If the returned size is smaller than `data.len()`, a
	/// [`PeerManager::write_buffer_space_avail`] call must be made the next time more data can be
	/// written.
	///
	/// If `continue_read` is *not* set, further [`PeerManager::read_event`] calls should be
	/// avoided until another call is made with it set. This allows us to pause read if there are
	/// too many outgoing messages queued for a peer to avoid DoS issues where a peer fills our
	/// buffer by sending us messages that need response without reading the responses.
	///
	/// Note that calls may be made with an empty `data` to update the `continue_read` flag.
	fn send_data(&self, data: Vec<u8>, continue_read: bool) -> u64;
	/// Disconnect the socket pointed to by this SocketDescriptor.
	///
	/// You do *not* need to call [`PeerManager::socket_disconnected`] with this socket after this
	/// call (doing so is a noop).
	fn disconnect_socket(&self);
	/// Checks if two objects are equal given this object and another SocketDescriptor
	fn eq(&self, other: std::sync::Arc<dyn SocketDescriptor>) -> bool;
	/// Calculate a succinct non-cryptographic hash for the object.
	/// This is used, for example, for inclusion of this object in a hash map.
	fn hash(&self) -> u64;
}

/// A holder for a (possibly foreign-language) implementation of SocketDescriptor,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct SocketDescriptorAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SocketDescriptor>,
}
impl core::cmp::PartialEq for SocketDescriptorAdapter {
	fn eq(&self, other: &Self) -> bool { self.inner.eq(std::sync::Arc::clone(&other.inner)) }
}
impl core::cmp::Eq for SocketDescriptorAdapter {}
impl core::hash::Hash for SocketDescriptorAdapter {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) { hasher.write_u64(self.inner.hash()) }
}
impl lightning::ln::peer_handler::SocketDescriptor for SocketDescriptorAdapter {
	fn send_data(&mut self, data: &[u8], continue_read: bool) -> usize {
		let mut ret = self.inner.send_data(data.iter().map(|inner_val| *inner_val).collect(), continue_read);
		ret as usize
	}
	fn disconnect_socket(&mut self) {
		let mut ret = self.inner.disconnect_socket();
		ret
	}
}

/// Details of a connected peer as returned by [`PeerManager::list_peers`].
#[derive(uniffi::Object)]
pub struct PeerDetails {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::PeerDetails>,
}
#[uniffi::export]
impl PeerDetails {
	/// The node id of the peer.
	///
	/// For outbound connections, this [`PublicKey`] will be the same as the `their_node_id` parameter
	/// passed in to [`PeerManager::new_outbound_connection`].
	pub fn get_counterparty_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.counterparty_node_id;
		Clone::clone(inner_val)
	}
	/// The node id of the peer.
	///
	/// For outbound connections, this [`PublicKey`] will be the same as the `their_node_id` parameter
	/// passed in to [`PeerManager::new_outbound_connection`].
	pub fn set_counterparty_node_id(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().counterparty_node_id = val;
	}
	/// The socket address the peer provided in the initial handshake.
	///
	/// Will only be `Some` if an address had been previously provided to
	/// [`PeerManager::new_outbound_connection`] or [`PeerManager::new_inbound_connection`].
	pub fn get_socket_address(&self) -> Option<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.socket_address;
		inner_val.as_ref().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val))
	}
	/// The socket address the peer provided in the initial handshake.
	///
	/// Will only be `Some` if an address had been previously provided to
	/// [`PeerManager::new_outbound_connection`] or [`PeerManager::new_inbound_connection`].
	pub fn set_socket_address(&self, val: Option<crate::lightning::ln::msgs::SocketAddress>) -> Result<(), crate::LdkError> {
		self.inner.write().unwrap().socket_address = val.map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.into_native()?) }).transpose()?;
		Ok(())
	}
	/// Indicates the direction of the peer connection.
	///
	/// Will be `true` for inbound connections, and `false` for outbound connections.
	pub fn get_is_inbound_connection(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.is_inbound_connection;
		*inner_val
	}
	/// Indicates the direction of the peer connection.
	///
	/// Will be `true` for inbound connections, and `false` for outbound connections.
	pub fn set_is_inbound_connection(&self, val: bool) {
		self.inner.write().unwrap().is_inbound_connection = val;
	}
}

/// Error for PeerManager errors. If you get one of these, you must disconnect the socket and
/// generate no further read_event/write_buffer_space_avail/socket_disconnected calls for the
/// descriptor.
#[derive(uniffi::Object)]
pub struct PeerHandleError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::peer_handler::PeerHandleError>,
}
