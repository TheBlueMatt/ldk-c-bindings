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
