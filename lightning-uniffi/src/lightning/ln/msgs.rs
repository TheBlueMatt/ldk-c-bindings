// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Wire messages, traits representing wire message handlers, and a few error types live here.
//!
//! For a normal node you probably don't need to use anything here, however, if you wish to split a
//! node into an internet-facing route/message socket handling daemon and a separate daemon (or
//! server entirely) which handles only channel-related messages you may wish to implement
//! [`ChannelMessageHandler`] yourself and use it to re-serialize messages and pass them across
//! daemons/servers.
//!
//! Note that if you go with such an architecture (instead of passing raw socket events to a
//! non-internet-facing system) you trust the frontend internet-facing system to not lie about the
//! source `node_id` of the message, however this does allow you to significantly reduce bandwidth
//! between the systems as routing messages can represent a significant chunk of bandwidth usage
//! (especially for non-channel-publicly-announcing nodes). As an alternate design which avoids
//! this issue, if you have sufficient bidirectional bandwidth between your systems, you may send
//! raw socket events into your non-internet-facing system and then send routing events back to
//! track the network on the less-secure system.

/// An error in decoding a message or struct.
#[derive(Clone, uniffi::Error)]
pub enum DecodeError {
	/// A version byte specified something we don't know how to handle.
	///
	/// Includes unknown realm byte in an onion hop data packet.
	UnknownVersion,
	/// Unknown feature mandating we fail to parse message (e.g., TLV with an even, unknown type)
	UnknownRequiredFeature,
	/// Value was invalid.
	///
	/// For example, a byte which was supposed to be a bool was something other than a 0
	/// or 1, a public key/private key/signature was invalid, text wasn't UTF-8, TLV was
	/// syntactically incorrect, etc.
	InvalidValue,
	/// The buffer to be read was too short.
	ShortRead,
	/// A length descriptor in the packet didn't describe the later data correctly.
	BadLengthDescriptor,
	/// Error from [`crate::io`].
	Io(crate::IoErrorKind),
	/// The message included zlib-compressed values, which we don't support.
	UnsupportedCompression,
	/// Value is validly encoded but is dangerous to use.
	///
	/// This is used for things like [`ChannelManager`] deserialization where we want to ensure
	/// that we don't use a [`ChannelManager`] which is in out of sync with the [`ChannelMonitor`].
	/// This indicates that there is a critical implementation flaw in the storage implementation
	/// and it's unsafe to continue.
	///
	/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
	/// [`ChannelMonitor`]: crate::chain::channelmonitor::ChannelMonitor
	DangerousValue,
}
impl DecodeError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::DecodeError) -> Self {
		match native {
			lightning::ln::msgs::DecodeError::UnknownVersion => DecodeError::UnknownVersion,
			lightning::ln::msgs::DecodeError::UnknownRequiredFeature => DecodeError::UnknownRequiredFeature,
			lightning::ln::msgs::DecodeError::InvalidValue => DecodeError::InvalidValue,
			lightning::ln::msgs::DecodeError::ShortRead => DecodeError::ShortRead,
			lightning::ln::msgs::DecodeError::BadLengthDescriptor => DecodeError::BadLengthDescriptor,
			lightning::ln::msgs::DecodeError::Io(orig_a, ..) => DecodeError::Io(crate::IoErrorKind::from_native(orig_a)),
			lightning::ln::msgs::DecodeError::UnsupportedCompression => DecodeError::UnsupportedCompression,
			lightning::ln::msgs::DecodeError::DangerousValue => DecodeError::DangerousValue,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of DecodeError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::msgs::DecodeError {
		match self {
			DecodeError::UnknownVersion => lightning::ln::msgs::DecodeError::UnknownVersion,
			DecodeError::UnknownRequiredFeature => lightning::ln::msgs::DecodeError::UnknownRequiredFeature,
			DecodeError::InvalidValue => lightning::ln::msgs::DecodeError::InvalidValue,
			DecodeError::ShortRead => lightning::ln::msgs::DecodeError::ShortRead,
			DecodeError::BadLengthDescriptor => lightning::ln::msgs::DecodeError::BadLengthDescriptor,
			DecodeError::Io(orig_a) => lightning::ln::msgs::DecodeError::Io(<lightning::io::ErrorKind>::from(orig_a.into_native())),
			DecodeError::UnsupportedCompression => lightning::ln::msgs::DecodeError::UnsupportedCompression,
			DecodeError::DangerousValue => lightning::ln::msgs::DecodeError::DangerousValue,
		}
	}
}
impl core::fmt::Display for DecodeError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl core::fmt::Debug for DecodeError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for DecodeError {}

/// Constructs a DecodeError from a IoError
#[uniffi::export]
pub fn decode_error_from_io_error(value: crate::IoError) -> crate::lightning::ln::msgs::DecodeError {
	crate::lightning::ln::msgs::DecodeError::from_native(&lightning::ln::msgs::DecodeError::from(<lightning::io::Error>::from(value.into_native())))
}

/// Get the string representation of a DecodeError
#[uniffi::export]
pub fn decode_error_to_str(obj: crate::lightning::ln::msgs::DecodeError) -> String {
	format!("{}", obj.into_native())
}

/// An [`init`] message to be sent to or received from a peer.
///
/// [`init`]: https://github.com/lightning/bolts/blob/master/01-messaging.md#the-init-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Init {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::Init>,
}
impl core::fmt::Debug for Init {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Init {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Init {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Init {
	/// Constructs a new Init given each field
	#[uniffi::constructor]
	pub fn new(features_arg: std::sync::Arc<crate::lightning_types::features::InitFeatures>, networks_arg: Option<Vec<bitcoin::constants::ChainHash>>, remote_network_address_arg: Option<crate::lightning::ln::msgs::SocketAddress>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::Init {
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			networks: networks_arg.map(|inner_arg| inner_arg.into_iter().map(|inner_arg| inner_arg).collect()),
			remote_network_address: remote_network_address_arg.map(|inner_arg| inner_arg.into_native()),
		}) }
	}
	/// Serialize the Init object into a byte array which can be read by Init::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Init from a byte array, created by Init::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::Init as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The relevant features which the sender supports.
	///
	/// The returned value is a copy: changing it does not change this Init. To change this
	/// Init, pass the changed value to `set_features`.
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).features;
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The relevant features which the sender supports.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Init.
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::InitFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Indicates chains the sender is interested in.
	///
	/// If there are no common chains, the connection will be closed.
	pub fn get_networks(&self) -> Option<Vec<bitcoin::constants::ChainHash>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).networks;
		inner_val.as_ref().map(|inner_val| inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect())
	}
	/// Indicates chains the sender is interested in.
	///
	/// If there are no common chains, the connection will be closed.
	pub fn set_networks(&self, val: Option<Vec<bitcoin::constants::ChainHash>>) {
		self.inner.write().unwrap().networks = val.map(|inner_arg| inner_arg.into_iter().map(|inner_arg| inner_arg).collect());
	}
	/// The receipient's network address.
	///
	/// This adds the option to report a remote IP address back to a connecting peer using the init
	/// message. A node can decide to use that information to discover a potential update to its
	/// public IPv4 address (NAT) and use that for a [`NodeAnnouncement`] update message containing
	/// the new address.
	///
	/// The returned value is a copy: changing it does not change this Init. To change this
	/// Init, pass the changed value to `set_remote_network_address`.
	pub fn get_remote_network_address(&self) -> Option<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).remote_network_address;
		inner_val.as_ref().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val))
	}
	/// The receipient's network address.
	///
	/// This adds the option to report a remote IP address back to a connecting peer using the init
	/// message. A node can decide to use that information to discover a potential update to its
	/// public IPv4 address (NAT) and use that for a [`NodeAnnouncement`] update message containing
	/// the new address.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Init.
	pub fn set_remote_network_address(&self, val: Option<crate::lightning::ln::msgs::SocketAddress>) {
		self.inner.write().unwrap().remote_network_address = val.map(|inner_arg| inner_arg.into_native());
	}
	/// Creates a copy of this Init: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`error`] message to be sent to or received from a peer.
///
/// [`error`]: https://github.com/lightning/bolts/blob/master/01-messaging.md#the-error-and-warning-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ErrorMessage {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ErrorMessage>,
}
impl core::fmt::Debug for ErrorMessage {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ErrorMessage {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ErrorMessage {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ErrorMessage {
	/// Constructs a new ErrorMessage given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, data_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ErrorMessage {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			data: data_arg,
		}) }
	}
	/// Serialize the ErrorMessage object into a byte array which can be read by ErrorMessage::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ErrorMessage from a byte array, created by ErrorMessage::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ErrorMessage as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID involved in the error.
	///
	/// All-0s indicates a general error unrelated to a specific channel, after which all channels
	/// with the sending peer should be closed.
	///
	/// The returned value is a copy: changing it does not change this ErrorMessage. To change this
	/// ErrorMessage, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID involved in the error.
	///
	/// All-0s indicates a general error unrelated to a specific channel, after which all channels
	/// with the sending peer should be closed.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ErrorMessage.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// A possibly human-readable error description.
	///
	/// The string should be sanitized before it is used (e.g., emitted to logs or printed to
	/// `stdout`). Otherwise, a well crafted error message may trigger a security vulnerability in
	/// the terminal emulator or the logging subsystem.
	pub fn get_data(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).data;
		inner_val.clone()
	}
	/// A possibly human-readable error description.
	///
	/// The string should be sanitized before it is used (e.g., emitted to logs or printed to
	/// `stdout`). Otherwise, a well crafted error message may trigger a security vulnerability in
	/// the terminal emulator or the logging subsystem.
	pub fn set_data(&self, val: String) {
		self.inner.write().unwrap().data = val;
	}
	/// Creates a copy of this ErrorMessage: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`warning`] message to be sent to or received from a peer.
///
/// [`warning`]: https://github.com/lightning/bolts/blob/master/01-messaging.md#the-error-and-warning-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct WarningMessage {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::WarningMessage>,
}
impl core::fmt::Debug for WarningMessage {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for WarningMessage {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for WarningMessage {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl WarningMessage {
	/// Constructs a new WarningMessage given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, data_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::WarningMessage {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			data: data_arg,
		}) }
	}
	/// Serialize the WarningMessage object into a byte array which can be read by WarningMessage::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a WarningMessage from a byte array, created by WarningMessage::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::WarningMessage as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID involved in the warning.
	///
	/// All-0s indicates a warning unrelated to a specific channel.
	///
	/// The returned value is a copy: changing it does not change this WarningMessage. To change this
	/// WarningMessage, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID involved in the warning.
	///
	/// All-0s indicates a warning unrelated to a specific channel.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this WarningMessage.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// A possibly human-readable warning description.
	///
	/// The string should be sanitized before it is used (e.g. emitted to logs or printed to
	/// stdout). Otherwise, a well crafted error message may trigger a security vulnerability in
	/// the terminal emulator or the logging subsystem.
	pub fn get_data(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).data;
		inner_val.clone()
	}
	/// A possibly human-readable warning description.
	///
	/// The string should be sanitized before it is used (e.g. emitted to logs or printed to
	/// stdout). Otherwise, a well crafted error message may trigger a security vulnerability in
	/// the terminal emulator or the logging subsystem.
	pub fn set_data(&self, val: String) {
		self.inner.write().unwrap().data = val;
	}
	/// Creates a copy of this WarningMessage: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`ping`] message to be sent to or received from a peer.
///
/// [`ping`]: https://github.com/lightning/bolts/blob/master/01-messaging.md#the-ping-and-pong-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Ping {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::Ping>,
}
impl core::fmt::Debug for Ping {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Ping {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Ping {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Ping {
	/// Constructs a new Ping given each field
	#[uniffi::constructor]
	pub fn new(ponglen_arg: u16, byteslen_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::Ping {
			ponglen: ponglen_arg,
			byteslen: byteslen_arg,
		}) }
	}
	/// Serialize the Ping object into a byte array which can be read by Ping::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Ping from a byte array, created by Ping::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::Ping as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The desired response length.
	pub fn get_ponglen(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).ponglen;
		*inner_val
	}
	/// The desired response length.
	pub fn set_ponglen(&self, val: u16) {
		self.inner.write().unwrap().ponglen = val;
	}
	/// The ping packet size.
	///
	/// This field is not sent on the wire. byteslen zeros are sent.
	pub fn get_byteslen(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).byteslen;
		*inner_val
	}
	/// The ping packet size.
	///
	/// This field is not sent on the wire. byteslen zeros are sent.
	pub fn set_byteslen(&self, val: u16) {
		self.inner.write().unwrap().byteslen = val;
	}
	/// Creates a copy of this Ping: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`pong`] message to be sent to or received from a peer.
///
/// [`pong`]: https://github.com/lightning/bolts/blob/master/01-messaging.md#the-ping-and-pong-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Pong {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::Pong>,
}
impl core::fmt::Debug for Pong {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Pong {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Pong {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Pong {
	/// Constructs a new Pong given each field
	#[uniffi::constructor]
	pub fn new(byteslen_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::Pong {
			byteslen: byteslen_arg,
		}) }
	}
	/// Serialize the Pong object into a byte array which can be read by Pong::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Pong from a byte array, created by Pong::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::Pong as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The pong packet size.
	///
	/// This field is not sent on the wire. byteslen zeros are sent.
	pub fn get_byteslen(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).byteslen;
		*inner_val
	}
	/// The pong packet size.
	///
	/// This field is not sent on the wire. byteslen zeros are sent.
	pub fn set_byteslen(&self, val: u16) {
		self.inner.write().unwrap().byteslen = val;
	}
	/// Creates a copy of this Pong: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Contains fields that are both common to [`open_channel`] and [`open_channel2`] messages.
///
/// [`open_channel`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-open_channel-message
/// [`open_channel2`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-open_channel2-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct CommonOpenChannelFields {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::CommonOpenChannelFields>,
}
impl core::fmt::Debug for CommonOpenChannelFields {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CommonOpenChannelFields {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for CommonOpenChannelFields {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl CommonOpenChannelFields {
	/// Constructs a new CommonOpenChannelFields given each field
	#[uniffi::constructor]
	pub fn new(chain_hash_arg: bitcoin::constants::ChainHash, temporary_channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, funding_satoshis_arg: u64, dust_limit_satoshis_arg: u64, max_htlc_value_in_flight_msat_arg: u64, htlc_minimum_msat_arg: u64, commitment_feerate_sat_per_1000_weight_arg: u32, to_self_delay_arg: u16, max_accepted_htlcs_arg: u16, funding_pubkey_arg: bitcoin::secp256k1::PublicKey, revocation_basepoint_arg: bitcoin::secp256k1::PublicKey, payment_basepoint_arg: bitcoin::secp256k1::PublicKey, delayed_payment_basepoint_arg: bitcoin::secp256k1::PublicKey, htlc_basepoint_arg: bitcoin::secp256k1::PublicKey, first_per_commitment_point_arg: bitcoin::secp256k1::PublicKey, channel_flags_arg: u8, shutdown_scriptpubkey_arg: Option<bitcoin::script::ScriptBuf>, channel_type_arg: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::CommonOpenChannelFields {
			chain_hash: chain_hash_arg,
			temporary_channel_id: { let inner_lock = temporary_channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_satoshis: funding_satoshis_arg,
			dust_limit_satoshis: dust_limit_satoshis_arg,
			max_htlc_value_in_flight_msat: max_htlc_value_in_flight_msat_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg,
			commitment_feerate_sat_per_1000_weight: commitment_feerate_sat_per_1000_weight_arg,
			to_self_delay: to_self_delay_arg,
			max_accepted_htlcs: max_accepted_htlcs_arg,
			funding_pubkey: funding_pubkey_arg,
			revocation_basepoint: revocation_basepoint_arg,
			payment_basepoint: payment_basepoint_arg,
			delayed_payment_basepoint: delayed_payment_basepoint_arg,
			htlc_basepoint: htlc_basepoint_arg,
			first_per_commitment_point: first_per_commitment_point_arg,
			channel_flags: channel_flags_arg,
			shutdown_scriptpubkey: shutdown_scriptpubkey_arg.map(|inner_arg| inner_arg),
			channel_type: channel_type_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// The genesis hash of the blockchain where the channel is to be opened
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain where the channel is to be opened
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// A temporary channel ID
	/// For V2 channels: derived using a zeroed out value for the channel acceptor's revocation basepoint
	/// For V1 channels: a temporary channel ID, until the funding outpoint is announced
	///
	/// The returned value is a copy: changing it does not change this CommonOpenChannelFields. To change this
	/// CommonOpenChannelFields, pass the changed value to `set_temporary_channel_id`.
	pub fn get_temporary_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).temporary_channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// A temporary channel ID
	/// For V2 channels: derived using a zeroed out value for the channel acceptor's revocation basepoint
	/// For V1 channels: a temporary channel ID, until the funding outpoint is announced
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommonOpenChannelFields.
	pub fn set_temporary_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().temporary_channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// For V1 channels: The channel value
	/// For V2 channels: Part of the channel value contributed by the channel initiator
	pub fn get_funding_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_satoshis;
		*inner_val
	}
	/// For V1 channels: The channel value
	/// For V2 channels: Part of the channel value contributed by the channel initiator
	pub fn set_funding_satoshis(&self, val: u64) {
		self.inner.write().unwrap().funding_satoshis = val;
	}
	/// The threshold below which outputs on transactions broadcast by the channel initiator will be
	/// omitted
	pub fn get_dust_limit_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).dust_limit_satoshis;
		*inner_val
	}
	/// The threshold below which outputs on transactions broadcast by the channel initiator will be
	/// omitted
	pub fn set_dust_limit_satoshis(&self, val: u64) {
		self.inner.write().unwrap().dust_limit_satoshis = val;
	}
	/// The maximum inbound HTLC value in flight towards channel initiator, in milli-satoshi
	pub fn get_max_htlc_value_in_flight_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_htlc_value_in_flight_msat;
		*inner_val
	}
	/// The maximum inbound HTLC value in flight towards channel initiator, in milli-satoshi
	pub fn set_max_htlc_value_in_flight_msat(&self, val: u64) {
		self.inner.write().unwrap().max_htlc_value_in_flight_msat = val;
	}
	/// The minimum HTLC size incoming to channel initiator, in milli-satoshi
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_minimum_msat;
		*inner_val
	}
	/// The minimum HTLC size incoming to channel initiator, in milli-satoshi
	pub fn set_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_minimum_msat = val;
	}
	/// The feerate for the commitment transaction set by the channel initiator until updated by
	/// [`UpdateFee`]
	pub fn get_commitment_feerate_sat_per_1000_weight(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).commitment_feerate_sat_per_1000_weight;
		*inner_val
	}
	/// The feerate for the commitment transaction set by the channel initiator until updated by
	/// [`UpdateFee`]
	pub fn set_commitment_feerate_sat_per_1000_weight(&self, val: u32) {
		self.inner.write().unwrap().commitment_feerate_sat_per_1000_weight = val;
	}
	/// The number of blocks which the counterparty will have to wait to claim on-chain funds if they
	/// broadcast a commitment transaction
	pub fn get_to_self_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).to_self_delay;
		*inner_val
	}
	/// The number of blocks which the counterparty will have to wait to claim on-chain funds if they
	/// broadcast a commitment transaction
	pub fn set_to_self_delay(&self, val: u16) {
		self.inner.write().unwrap().to_self_delay = val;
	}
	/// The maximum number of inbound HTLCs towards channel initiator
	pub fn get_max_accepted_htlcs(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_accepted_htlcs;
		*inner_val
	}
	/// The maximum number of inbound HTLCs towards channel initiator
	pub fn set_max_accepted_htlcs(&self, val: u16) {
		self.inner.write().unwrap().max_accepted_htlcs = val;
	}
	/// The channel initiator's key controlling the funding transaction
	pub fn get_funding_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_pubkey;
		Clone::clone(inner_val)
	}
	/// The channel initiator's key controlling the funding transaction
	pub fn set_funding_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().funding_pubkey = val;
	}
	/// Used to derive a revocation key for transactions broadcast by counterparty
	pub fn get_revocation_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).revocation_basepoint;
		Clone::clone(inner_val)
	}
	/// Used to derive a revocation key for transactions broadcast by counterparty
	pub fn set_revocation_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().revocation_basepoint = val;
	}
	/// A payment key to channel initiator for transactions broadcast by counterparty
	pub fn get_payment_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_basepoint;
		Clone::clone(inner_val)
	}
	/// A payment key to channel initiator for transactions broadcast by counterparty
	pub fn set_payment_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().payment_basepoint = val;
	}
	/// Used to derive a payment key to channel initiator for transactions broadcast by channel
	/// initiator
	pub fn get_delayed_payment_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).delayed_payment_basepoint;
		Clone::clone(inner_val)
	}
	/// Used to derive a payment key to channel initiator for transactions broadcast by channel
	/// initiator
	pub fn set_delayed_payment_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().delayed_payment_basepoint = val;
	}
	/// Used to derive an HTLC payment key to channel initiator
	pub fn get_htlc_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_basepoint;
		Clone::clone(inner_val)
	}
	/// Used to derive an HTLC payment key to channel initiator
	pub fn set_htlc_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().htlc_basepoint = val;
	}
	/// The first to-be-broadcast-by-channel-initiator transaction's per commitment point
	pub fn get_first_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).first_per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The first to-be-broadcast-by-channel-initiator transaction's per commitment point
	pub fn set_first_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().first_per_commitment_point = val;
	}
	/// The channel flags to be used
	pub fn get_channel_flags(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_flags;
		*inner_val
	}
	/// The channel flags to be used
	pub fn set_channel_flags(&self, val: u8) {
		self.inner.write().unwrap().channel_flags = val;
	}
	/// Optionally, a request to pre-set the to-channel-initiator output's scriptPubkey for when we
	/// collaboratively close
	pub fn get_shutdown_scriptpubkey(&self) -> Option<bitcoin::script::ScriptBuf> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).shutdown_scriptpubkey;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Optionally, a request to pre-set the to-channel-initiator output's scriptPubkey for when we
	/// collaboratively close
	pub fn set_shutdown_scriptpubkey(&self, val: Option<bitcoin::script::ScriptBuf>) {
		self.inner.write().unwrap().shutdown_scriptpubkey = val.map(|inner_arg| inner_arg);
	}
	/// The channel type that this channel will represent. As defined in the latest
	/// specification, this field is required. However, it is an `Option` for legacy reasons.
	///
	/// The returned value is a copy: changing it does not change this CommonOpenChannelFields. To change this
	/// CommonOpenChannelFields, pass the changed value to `set_channel_type`.
	pub fn get_channel_type(&self) -> Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_type;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The channel type that this channel will represent. As defined in the latest
	/// specification, this field is required. However, it is an `Option` for legacy reasons.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommonOpenChannelFields.
	pub fn set_channel_type(&self, val: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>) {
		self.inner.write().unwrap().channel_type = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this CommonOpenChannelFields: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The [`ChannelParameters`] for this channel.
	pub fn channel_parameters(&self) -> std::sync::Arc<crate::lightning::ln::msgs::ChannelParameters> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.channel_parameters();
		std::sync::Arc::new(crate::lightning::ln::msgs::ChannelParameters { inner: std::sync::RwLock::new(ret) })
	}
}

/// A subset of [`CommonOpenChannelFields`], containing various parameters which are set by the
/// channel initiator and which are not part of the channel funding transaction.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ChannelParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ChannelParameters>,
}
impl core::fmt::Debug for ChannelParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelParameters {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelParameters {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelParameters {
	/// Constructs a new ChannelParameters given each field
	#[uniffi::constructor]
	pub fn new(dust_limit_satoshis_arg: u64, max_htlc_value_in_flight_msat_arg: u64, htlc_minimum_msat_arg: u64, commitment_feerate_sat_per_1000_weight_arg: u32, to_self_delay_arg: u16, max_accepted_htlcs_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ChannelParameters {
			dust_limit_satoshis: dust_limit_satoshis_arg,
			max_htlc_value_in_flight_msat: max_htlc_value_in_flight_msat_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg,
			commitment_feerate_sat_per_1000_weight: commitment_feerate_sat_per_1000_weight_arg,
			to_self_delay: to_self_delay_arg,
			max_accepted_htlcs: max_accepted_htlcs_arg,
		}) }
	}
	/// The threshold below which outputs on transactions broadcast by the channel initiator will be
	/// omitted.
	pub fn get_dust_limit_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).dust_limit_satoshis;
		*inner_val
	}
	/// The threshold below which outputs on transactions broadcast by the channel initiator will be
	/// omitted.
	pub fn set_dust_limit_satoshis(&self, val: u64) {
		self.inner.write().unwrap().dust_limit_satoshis = val;
	}
	/// The maximum inbound HTLC value in flight towards channel initiator, in milli-satoshi
	pub fn get_max_htlc_value_in_flight_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_htlc_value_in_flight_msat;
		*inner_val
	}
	/// The maximum inbound HTLC value in flight towards channel initiator, in milli-satoshi
	pub fn set_max_htlc_value_in_flight_msat(&self, val: u64) {
		self.inner.write().unwrap().max_htlc_value_in_flight_msat = val;
	}
	/// The minimum HTLC size for HTLCs towards the channel initiator, in milli-satoshi
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_minimum_msat;
		*inner_val
	}
	/// The minimum HTLC size for HTLCs towards the channel initiator, in milli-satoshi
	pub fn set_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_minimum_msat = val;
	}
	/// The feerate for the commitment transaction set by the channel initiator until updated by
	/// [`UpdateFee`]
	pub fn get_commitment_feerate_sat_per_1000_weight(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).commitment_feerate_sat_per_1000_weight;
		*inner_val
	}
	/// The feerate for the commitment transaction set by the channel initiator until updated by
	/// [`UpdateFee`]
	pub fn set_commitment_feerate_sat_per_1000_weight(&self, val: u32) {
		self.inner.write().unwrap().commitment_feerate_sat_per_1000_weight = val;
	}
	/// The number of blocks which the non-channel-initator will have to wait to claim on-chain
	/// funds if they broadcast a commitment transaction.
	pub fn get_to_self_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).to_self_delay;
		*inner_val
	}
	/// The number of blocks which the non-channel-initator will have to wait to claim on-chain
	/// funds if they broadcast a commitment transaction.
	pub fn set_to_self_delay(&self, val: u16) {
		self.inner.write().unwrap().to_self_delay = val;
	}
	/// The maximum number of pending HTLCs towards the channel initiator.
	pub fn get_max_accepted_htlcs(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_accepted_htlcs;
		*inner_val
	}
	/// The maximum number of pending HTLCs towards the channel initiator.
	pub fn set_max_accepted_htlcs(&self, val: u16) {
		self.inner.write().unwrap().max_accepted_htlcs = val;
	}
	/// Creates a copy of this ChannelParameters: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`open_channel`] message to be sent to or received from a peer.
///
/// Used in V1 channel establishment
///
/// [`open_channel`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-open_channel-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct OpenChannel {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::OpenChannel>,
}
impl core::fmt::Debug for OpenChannel {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OpenChannel {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for OpenChannel {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl OpenChannel {
	/// Constructs a new OpenChannel given each field
	#[uniffi::constructor]
	pub fn new(common_fields_arg: std::sync::Arc<crate::lightning::ln::msgs::CommonOpenChannelFields>, push_msat_arg: u64, channel_reserve_satoshis_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::OpenChannel {
			common_fields: { let inner_lock = common_fields_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			push_msat: push_msat_arg,
			channel_reserve_satoshis: channel_reserve_satoshis_arg,
		}) }
	}
	/// Serialize the OpenChannel object into a byte array which can be read by OpenChannel::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OpenChannel from a byte array, created by OpenChannel::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::OpenChannel as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Common fields of `open_channel(2)`-like messages
	///
	/// The returned value is a copy: changing it does not change this OpenChannel. To change this
	/// OpenChannel, pass the changed value to `set_common_fields`.
	pub fn get_common_fields(&self) -> std::sync::Arc<crate::lightning::ln::msgs::CommonOpenChannelFields> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).common_fields;
		std::sync::Arc::new(crate::lightning::ln::msgs::CommonOpenChannelFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Common fields of `open_channel(2)`-like messages
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OpenChannel.
	pub fn set_common_fields(&self, val: std::sync::Arc<crate::lightning::ln::msgs::CommonOpenChannelFields>) {
		self.inner.write().unwrap().common_fields = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The amount to push to the counterparty as part of the open, in milli-satoshi
	pub fn get_push_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).push_msat;
		*inner_val
	}
	/// The amount to push to the counterparty as part of the open, in milli-satoshi
	pub fn set_push_msat(&self, val: u64) {
		self.inner.write().unwrap().push_msat = val;
	}
	/// The minimum value unencumbered by HTLCs for the counterparty to keep in the channel
	pub fn get_channel_reserve_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_reserve_satoshis;
		*inner_val
	}
	/// The minimum value unencumbered by HTLCs for the counterparty to keep in the channel
	pub fn set_channel_reserve_satoshis(&self, val: u64) {
		self.inner.write().unwrap().channel_reserve_satoshis = val;
	}
	/// Creates a copy of this OpenChannel: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`open_channel2`] message to be sent by or received from the channel initiator.
///
/// Used in V2 channel establishment
///
/// [`open_channel2`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-open_channel2-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct OpenChannelV2 {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::OpenChannelV2>,
}
impl core::fmt::Debug for OpenChannelV2 {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OpenChannelV2 {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for OpenChannelV2 {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl OpenChannelV2 {
	/// Constructs a new OpenChannelV2 given each field
	#[uniffi::constructor]
	pub fn new(common_fields_arg: std::sync::Arc<crate::lightning::ln::msgs::CommonOpenChannelFields>, funding_feerate_sat_per_1000_weight_arg: u32, locktime_arg: u32, second_per_commitment_point_arg: bitcoin::secp256k1::PublicKey, require_confirmed_inputs_arg: bool, disable_channel_reserve_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::OpenChannelV2 {
			common_fields: { let inner_lock = common_fields_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_feerate_sat_per_1000_weight: funding_feerate_sat_per_1000_weight_arg,
			locktime: locktime_arg,
			second_per_commitment_point: second_per_commitment_point_arg,
			require_confirmed_inputs: if require_confirmed_inputs_arg { Some(()) } else { None },
			disable_channel_reserve: if disable_channel_reserve_arg { Some(()) } else { None },
		}) }
	}
	/// Serialize the OpenChannelV2 object into a byte array which can be read by OpenChannelV2::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OpenChannelV2 from a byte array, created by OpenChannelV2::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::OpenChannelV2 as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Common fields of `open_channel(2)`-like messages
	///
	/// The returned value is a copy: changing it does not change this OpenChannelV2. To change this
	/// OpenChannelV2, pass the changed value to `set_common_fields`.
	pub fn get_common_fields(&self) -> std::sync::Arc<crate::lightning::ln::msgs::CommonOpenChannelFields> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).common_fields;
		std::sync::Arc::new(crate::lightning::ln::msgs::CommonOpenChannelFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Common fields of `open_channel(2)`-like messages
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OpenChannelV2.
	pub fn set_common_fields(&self, val: std::sync::Arc<crate::lightning::ln::msgs::CommonOpenChannelFields>) {
		self.inner.write().unwrap().common_fields = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The feerate for the funding transaction set by the channel initiator
	pub fn get_funding_feerate_sat_per_1000_weight(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_feerate_sat_per_1000_weight;
		*inner_val
	}
	/// The feerate for the funding transaction set by the channel initiator
	pub fn set_funding_feerate_sat_per_1000_weight(&self, val: u32) {
		self.inner.write().unwrap().funding_feerate_sat_per_1000_weight = val;
	}
	/// The locktime for the funding transaction
	pub fn get_locktime(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).locktime;
		*inner_val
	}
	/// The locktime for the funding transaction
	pub fn set_locktime(&self, val: u32) {
		self.inner.write().unwrap().locktime = val;
	}
	/// The second to-be-broadcast-by-channel-initiator transaction's per commitment point
	pub fn get_second_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).second_per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The second to-be-broadcast-by-channel-initiator transaction's per commitment point
	pub fn set_second_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().second_per_commitment_point = val;
	}
	/// Optionally, a requirement that only confirmed inputs can be added
	pub fn get_require_confirmed_inputs(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).require_confirmed_inputs;
		inner_val.is_some()
	}
	/// Optionally, a requirement that only confirmed inputs can be added
	pub fn set_require_confirmed_inputs(&self, val: bool) {
		self.inner.write().unwrap().require_confirmed_inputs = if val { Some(()) } else { None };
	}
	/// Optionally, disables the channel reserve of the receiver
	pub fn get_disable_channel_reserve(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).disable_channel_reserve;
		inner_val.is_some()
	}
	/// Optionally, disables the channel reserve of the receiver
	pub fn set_disable_channel_reserve(&self, val: bool) {
		self.inner.write().unwrap().disable_channel_reserve = if val { Some(()) } else { None };
	}
	/// Creates a copy of this OpenChannelV2: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Contains fields that are both common to [`accept_channel`] and [`accept_channel2`] messages.
///
/// [`accept_channel`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-accept_channel-message
/// [`accept_channel2`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-accept_channel2-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct CommonAcceptChannelFields {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::CommonAcceptChannelFields>,
}
impl core::fmt::Debug for CommonAcceptChannelFields {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CommonAcceptChannelFields {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for CommonAcceptChannelFields {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl CommonAcceptChannelFields {
	/// Constructs a new CommonAcceptChannelFields given each field
	#[uniffi::constructor]
	pub fn new(temporary_channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, dust_limit_satoshis_arg: u64, max_htlc_value_in_flight_msat_arg: u64, htlc_minimum_msat_arg: u64, minimum_depth_arg: u32, to_self_delay_arg: u16, max_accepted_htlcs_arg: u16, funding_pubkey_arg: bitcoin::secp256k1::PublicKey, revocation_basepoint_arg: bitcoin::secp256k1::PublicKey, payment_basepoint_arg: bitcoin::secp256k1::PublicKey, delayed_payment_basepoint_arg: bitcoin::secp256k1::PublicKey, htlc_basepoint_arg: bitcoin::secp256k1::PublicKey, first_per_commitment_point_arg: bitcoin::secp256k1::PublicKey, shutdown_scriptpubkey_arg: Option<bitcoin::script::ScriptBuf>, channel_type_arg: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::CommonAcceptChannelFields {
			temporary_channel_id: { let inner_lock = temporary_channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			dust_limit_satoshis: dust_limit_satoshis_arg,
			max_htlc_value_in_flight_msat: max_htlc_value_in_flight_msat_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg,
			minimum_depth: minimum_depth_arg,
			to_self_delay: to_self_delay_arg,
			max_accepted_htlcs: max_accepted_htlcs_arg,
			funding_pubkey: funding_pubkey_arg,
			revocation_basepoint: revocation_basepoint_arg,
			payment_basepoint: payment_basepoint_arg,
			delayed_payment_basepoint: delayed_payment_basepoint_arg,
			htlc_basepoint: htlc_basepoint_arg,
			first_per_commitment_point: first_per_commitment_point_arg,
			shutdown_scriptpubkey: shutdown_scriptpubkey_arg.map(|inner_arg| inner_arg),
			channel_type: channel_type_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// The same `temporary_channel_id` received from the initiator's `open_channel2` or `open_channel` message.
	///
	/// The returned value is a copy: changing it does not change this CommonAcceptChannelFields. To change this
	/// CommonAcceptChannelFields, pass the changed value to `set_temporary_channel_id`.
	pub fn get_temporary_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).temporary_channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The same `temporary_channel_id` received from the initiator's `open_channel2` or `open_channel` message.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommonAcceptChannelFields.
	pub fn set_temporary_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().temporary_channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The threshold below which outputs on transactions broadcast by the channel acceptor will be
	/// omitted
	pub fn get_dust_limit_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).dust_limit_satoshis;
		*inner_val
	}
	/// The threshold below which outputs on transactions broadcast by the channel acceptor will be
	/// omitted
	pub fn set_dust_limit_satoshis(&self, val: u64) {
		self.inner.write().unwrap().dust_limit_satoshis = val;
	}
	/// The maximum inbound HTLC value in flight towards sender, in milli-satoshi
	pub fn get_max_htlc_value_in_flight_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_htlc_value_in_flight_msat;
		*inner_val
	}
	/// The maximum inbound HTLC value in flight towards sender, in milli-satoshi
	pub fn set_max_htlc_value_in_flight_msat(&self, val: u64) {
		self.inner.write().unwrap().max_htlc_value_in_flight_msat = val;
	}
	/// The minimum HTLC size incoming to channel acceptor, in milli-satoshi
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_minimum_msat;
		*inner_val
	}
	/// The minimum HTLC size incoming to channel acceptor, in milli-satoshi
	pub fn set_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_minimum_msat = val;
	}
	/// Minimum depth of the funding transaction before the channel is considered open
	pub fn get_minimum_depth(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).minimum_depth;
		*inner_val
	}
	/// Minimum depth of the funding transaction before the channel is considered open
	pub fn set_minimum_depth(&self, val: u32) {
		self.inner.write().unwrap().minimum_depth = val;
	}
	/// The number of blocks which the counterparty will have to wait to claim on-chain funds if they
	/// broadcast a commitment transaction
	pub fn get_to_self_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).to_self_delay;
		*inner_val
	}
	/// The number of blocks which the counterparty will have to wait to claim on-chain funds if they
	/// broadcast a commitment transaction
	pub fn set_to_self_delay(&self, val: u16) {
		self.inner.write().unwrap().to_self_delay = val;
	}
	/// The maximum number of inbound HTLCs towards channel acceptor
	pub fn get_max_accepted_htlcs(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_accepted_htlcs;
		*inner_val
	}
	/// The maximum number of inbound HTLCs towards channel acceptor
	pub fn set_max_accepted_htlcs(&self, val: u16) {
		self.inner.write().unwrap().max_accepted_htlcs = val;
	}
	/// The channel acceptor's key controlling the funding transaction
	pub fn get_funding_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_pubkey;
		Clone::clone(inner_val)
	}
	/// The channel acceptor's key controlling the funding transaction
	pub fn set_funding_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().funding_pubkey = val;
	}
	/// Used to derive a revocation key for transactions broadcast by counterparty
	pub fn get_revocation_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).revocation_basepoint;
		Clone::clone(inner_val)
	}
	/// Used to derive a revocation key for transactions broadcast by counterparty
	pub fn set_revocation_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().revocation_basepoint = val;
	}
	/// A payment key to channel acceptor for transactions broadcast by counterparty
	pub fn get_payment_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_basepoint;
		Clone::clone(inner_val)
	}
	/// A payment key to channel acceptor for transactions broadcast by counterparty
	pub fn set_payment_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().payment_basepoint = val;
	}
	/// Used to derive a payment key to channel acceptor for transactions broadcast by channel
	/// acceptor
	pub fn get_delayed_payment_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).delayed_payment_basepoint;
		Clone::clone(inner_val)
	}
	/// Used to derive a payment key to channel acceptor for transactions broadcast by channel
	/// acceptor
	pub fn set_delayed_payment_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().delayed_payment_basepoint = val;
	}
	/// Used to derive an HTLC payment key to channel acceptor for transactions broadcast by counterparty
	pub fn get_htlc_basepoint(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_basepoint;
		Clone::clone(inner_val)
	}
	/// Used to derive an HTLC payment key to channel acceptor for transactions broadcast by counterparty
	pub fn set_htlc_basepoint(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().htlc_basepoint = val;
	}
	/// The first to-be-broadcast-by-channel-acceptor transaction's per commitment point
	pub fn get_first_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).first_per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The first to-be-broadcast-by-channel-acceptor transaction's per commitment point
	pub fn set_first_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().first_per_commitment_point = val;
	}
	/// Optionally, a request to pre-set the to-channel-acceptor output's scriptPubkey for when we
	/// collaboratively close
	pub fn get_shutdown_scriptpubkey(&self) -> Option<bitcoin::script::ScriptBuf> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).shutdown_scriptpubkey;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Optionally, a request to pre-set the to-channel-acceptor output's scriptPubkey for when we
	/// collaboratively close
	pub fn set_shutdown_scriptpubkey(&self, val: Option<bitcoin::script::ScriptBuf>) {
		self.inner.write().unwrap().shutdown_scriptpubkey = val.map(|inner_arg| inner_arg);
	}
	/// The channel type that this channel will represent. As defined in the latest
	/// specification, this field is required. However, it is an `Option` for legacy reasons.
	///
	/// This is required to match the equivalent field in [`OpenChannel`] or [`OpenChannelV2`]'s
	/// [`CommonOpenChannelFields::channel_type`].
	///
	/// The returned value is a copy: changing it does not change this CommonAcceptChannelFields. To change this
	/// CommonAcceptChannelFields, pass the changed value to `set_channel_type`.
	pub fn get_channel_type(&self) -> Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_type;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The channel type that this channel will represent. As defined in the latest
	/// specification, this field is required. However, it is an `Option` for legacy reasons.
	///
	/// This is required to match the equivalent field in [`OpenChannel`] or [`OpenChannelV2`]'s
	/// [`CommonOpenChannelFields::channel_type`].
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommonAcceptChannelFields.
	pub fn set_channel_type(&self, val: Option<std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>>) {
		self.inner.write().unwrap().channel_type = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this CommonAcceptChannelFields: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`accept_channel`] message to be sent to or received from a peer.
///
/// Used in V1 channel establishment
///
/// [`accept_channel`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-accept_channel-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct AcceptChannel {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::AcceptChannel>,
}
impl core::fmt::Debug for AcceptChannel {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for AcceptChannel {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for AcceptChannel {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl AcceptChannel {
	/// Constructs a new AcceptChannel given each field
	#[uniffi::constructor]
	pub fn new(common_fields_arg: std::sync::Arc<crate::lightning::ln::msgs::CommonAcceptChannelFields>, channel_reserve_satoshis_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::AcceptChannel {
			common_fields: { let inner_lock = common_fields_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			channel_reserve_satoshis: channel_reserve_satoshis_arg,
		}) }
	}
	/// Serialize the AcceptChannel object into a byte array which can be read by AcceptChannel::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a AcceptChannel from a byte array, created by AcceptChannel::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::AcceptChannel as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Common fields of `accept_channel(2)`-like messages
	///
	/// The returned value is a copy: changing it does not change this AcceptChannel. To change this
	/// AcceptChannel, pass the changed value to `set_common_fields`.
	pub fn get_common_fields(&self) -> std::sync::Arc<crate::lightning::ln::msgs::CommonAcceptChannelFields> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).common_fields;
		std::sync::Arc::new(crate::lightning::ln::msgs::CommonAcceptChannelFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Common fields of `accept_channel(2)`-like messages
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this AcceptChannel.
	pub fn set_common_fields(&self, val: std::sync::Arc<crate::lightning::ln::msgs::CommonAcceptChannelFields>) {
		self.inner.write().unwrap().common_fields = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The minimum value unencumbered by HTLCs for the counterparty to keep in the channel
	pub fn get_channel_reserve_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_reserve_satoshis;
		*inner_val
	}
	/// The minimum value unencumbered by HTLCs for the counterparty to keep in the channel
	pub fn set_channel_reserve_satoshis(&self, val: u64) {
		self.inner.write().unwrap().channel_reserve_satoshis = val;
	}
	/// Creates a copy of this AcceptChannel: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`accept_channel2`] message to be sent by or received from the channel accepter.
///
/// Used in V2 channel establishment
///
/// [`accept_channel2`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-accept_channel2-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct AcceptChannelV2 {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::AcceptChannelV2>,
}
impl core::fmt::Debug for AcceptChannelV2 {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for AcceptChannelV2 {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for AcceptChannelV2 {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl AcceptChannelV2 {
	/// Constructs a new AcceptChannelV2 given each field
	#[uniffi::constructor]
	pub fn new(common_fields_arg: std::sync::Arc<crate::lightning::ln::msgs::CommonAcceptChannelFields>, funding_satoshis_arg: u64, second_per_commitment_point_arg: bitcoin::secp256k1::PublicKey, require_confirmed_inputs_arg: bool, disable_channel_reserve_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::AcceptChannelV2 {
			common_fields: { let inner_lock = common_fields_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_satoshis: funding_satoshis_arg,
			second_per_commitment_point: second_per_commitment_point_arg,
			require_confirmed_inputs: if require_confirmed_inputs_arg { Some(()) } else { None },
			disable_channel_reserve: if disable_channel_reserve_arg { Some(()) } else { None },
		}) }
	}
	/// Serialize the AcceptChannelV2 object into a byte array which can be read by AcceptChannelV2::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a AcceptChannelV2 from a byte array, created by AcceptChannelV2::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::AcceptChannelV2 as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Common fields of `accept_channel(2)`-like messages
	///
	/// The returned value is a copy: changing it does not change this AcceptChannelV2. To change this
	/// AcceptChannelV2, pass the changed value to `set_common_fields`.
	pub fn get_common_fields(&self) -> std::sync::Arc<crate::lightning::ln::msgs::CommonAcceptChannelFields> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).common_fields;
		std::sync::Arc::new(crate::lightning::ln::msgs::CommonAcceptChannelFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Common fields of `accept_channel(2)`-like messages
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this AcceptChannelV2.
	pub fn set_common_fields(&self, val: std::sync::Arc<crate::lightning::ln::msgs::CommonAcceptChannelFields>) {
		self.inner.write().unwrap().common_fields = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Part of the channel value contributed by the channel acceptor
	pub fn get_funding_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_satoshis;
		*inner_val
	}
	/// Part of the channel value contributed by the channel acceptor
	pub fn set_funding_satoshis(&self, val: u64) {
		self.inner.write().unwrap().funding_satoshis = val;
	}
	/// The second to-be-broadcast-by-channel-acceptor transaction's per commitment point
	pub fn get_second_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).second_per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The second to-be-broadcast-by-channel-acceptor transaction's per commitment point
	pub fn set_second_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().second_per_commitment_point = val;
	}
	/// Optionally, a requirement that only confirmed inputs can be added
	pub fn get_require_confirmed_inputs(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).require_confirmed_inputs;
		inner_val.is_some()
	}
	/// Optionally, a requirement that only confirmed inputs can be added
	pub fn set_require_confirmed_inputs(&self, val: bool) {
		self.inner.write().unwrap().require_confirmed_inputs = if val { Some(()) } else { None };
	}
	/// Optionally, disables the channel reserve of the receiver
	pub fn get_disable_channel_reserve(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).disable_channel_reserve;
		inner_val.is_some()
	}
	/// Optionally, disables the channel reserve of the receiver
	pub fn set_disable_channel_reserve(&self, val: bool) {
		self.inner.write().unwrap().disable_channel_reserve = if val { Some(()) } else { None };
	}
	/// Creates a copy of this AcceptChannelV2: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`funding_created`] message to be sent to or received from a peer.
///
/// Used in V1 channel establishment
///
/// [`funding_created`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-funding_created-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct FundingCreated {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::FundingCreated>,
}
impl core::fmt::Debug for FundingCreated {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FundingCreated {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for FundingCreated {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl FundingCreated {
	/// Constructs a new FundingCreated given each field
	#[uniffi::constructor]
	pub fn new(temporary_channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, funding_txid_arg: bitcoin::hash_types::Txid, funding_output_index_arg: u16, signature_arg: bitcoin::secp256k1::ecdsa::Signature) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::FundingCreated {
			temporary_channel_id: { let inner_lock = temporary_channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_txid: funding_txid_arg,
			funding_output_index: funding_output_index_arg,
			signature: signature_arg,
		}) }
	}
	/// Serialize the FundingCreated object into a byte array which can be read by FundingCreated::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a FundingCreated from a byte array, created by FundingCreated::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::FundingCreated as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// A temporary channel ID, until the funding is established
	///
	/// The returned value is a copy: changing it does not change this FundingCreated. To change this
	/// FundingCreated, pass the changed value to `set_temporary_channel_id`.
	pub fn get_temporary_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).temporary_channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// A temporary channel ID, until the funding is established
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this FundingCreated.
	pub fn set_temporary_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().temporary_channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The funding transaction ID
	pub fn get_funding_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_txid;
		Clone::clone(inner_val)
	}
	/// The funding transaction ID
	pub fn set_funding_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().funding_txid = val;
	}
	/// The specific output index funding this channel
	pub fn get_funding_output_index(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_output_index;
		*inner_val
	}
	/// The specific output index funding this channel
	pub fn set_funding_output_index(&self, val: u16) {
		self.inner.write().unwrap().funding_output_index = val;
	}
	/// The signature of the channel initiator (funder) on the initial commitment transaction
	pub fn get_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).signature;
		Clone::clone(inner_val)
	}
	/// The signature of the channel initiator (funder) on the initial commitment transaction
	pub fn set_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().signature = val;
	}
	/// Creates a copy of this FundingCreated: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`funding_signed`] message to be sent to or received from a peer.
///
/// Used in V1 channel establishment
///
/// [`funding_signed`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-funding_signed-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct FundingSigned {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::FundingSigned>,
}
impl core::fmt::Debug for FundingSigned {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FundingSigned {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for FundingSigned {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl FundingSigned {
	/// Constructs a new FundingSigned given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, signature_arg: bitcoin::secp256k1::ecdsa::Signature) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::FundingSigned {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			signature: signature_arg,
		}) }
	}
	/// Serialize the FundingSigned object into a byte array which can be read by FundingSigned::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a FundingSigned from a byte array, created by FundingSigned::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::FundingSigned as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this FundingSigned. To change this
	/// FundingSigned, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this FundingSigned.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The signature of the channel acceptor (fundee) on the initial commitment transaction
	pub fn get_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).signature;
		Clone::clone(inner_val)
	}
	/// The signature of the channel acceptor (fundee) on the initial commitment transaction
	pub fn set_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().signature = val;
	}
	/// Creates a copy of this FundingSigned: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`channel_ready`] message to be sent to or received from a peer.
///
/// [`channel_ready`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-channel_ready-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ChannelReady {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ChannelReady>,
}
impl core::fmt::Debug for ChannelReady {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelReady {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelReady {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelReady {
	/// Constructs a new ChannelReady given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, next_per_commitment_point_arg: bitcoin::secp256k1::PublicKey, short_channel_id_alias_arg: Option<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ChannelReady {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			next_per_commitment_point: next_per_commitment_point_arg,
			short_channel_id_alias: short_channel_id_alias_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the ChannelReady object into a byte array which can be read by ChannelReady::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelReady from a byte array, created by ChannelReady::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ChannelReady as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this ChannelReady. To change this
	/// ChannelReady, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelReady.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The per-commitment point of the second commitment transaction
	pub fn get_next_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The per-commitment point of the second commitment transaction
	pub fn set_next_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().next_per_commitment_point = val;
	}
	/// If set, provides a `short_channel_id` alias for this channel.
	///
	/// The sender will accept payments to be forwarded over this SCID and forward them to this
	/// messages' recipient.
	pub fn get_short_channel_id_alias(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id_alias;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// If set, provides a `short_channel_id` alias for this channel.
	///
	/// The sender will accept payments to be forwarded over this SCID and forward them to this
	/// messages' recipient.
	pub fn set_short_channel_id_alias(&self, val: Option<u64>) {
		self.inner.write().unwrap().short_channel_id_alias = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this ChannelReady: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An `stfu` (quiescence) message to be sent by or received from the stfu initiator.
///
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct Stfu {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::Stfu>,
}
impl core::fmt::Debug for Stfu {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Stfu {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl Stfu {
	/// Constructs a new Stfu given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, initiator_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::Stfu {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			initiator: initiator_arg,
		}) }
	}
	/// Serialize the Stfu object into a byte array which can be read by Stfu::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Stfu from a byte array, created by Stfu::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::Stfu as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID where quiescence is intended
	///
	/// The returned value is a copy: changing it does not change this Stfu. To change this
	/// Stfu, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID where quiescence is intended
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Stfu.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Initiator flag, true if initiating, false if replying to an stfu.
	pub fn get_initiator(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).initiator;
		*inner_val
	}
	/// Initiator flag, true if initiating, false if replying to an stfu.
	pub fn set_initiator(&self, val: bool) {
		self.inner.write().unwrap().initiator = val;
	}
	/// Creates a copy of this Stfu: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A `splice_init` message to be sent by or received from the stfu initiator (splice initiator).
///
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SpliceInit {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::SpliceInit>,
}
impl core::fmt::Debug for SpliceInit {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SpliceInit {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SpliceInit {
	/// Constructs a new SpliceInit given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, funding_contribution_satoshis_arg: i64, funding_feerate_per_kw_arg: u32, locktime_arg: u32, funding_pubkey_arg: bitcoin::secp256k1::PublicKey, require_confirmed_inputs_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::SpliceInit {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_contribution_satoshis: funding_contribution_satoshis_arg,
			funding_feerate_per_kw: funding_feerate_per_kw_arg,
			locktime: locktime_arg,
			funding_pubkey: funding_pubkey_arg,
			require_confirmed_inputs: if require_confirmed_inputs_arg { Some(()) } else { None },
		}) }
	}
	/// Serialize the SpliceInit object into a byte array which can be read by SpliceInit::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a SpliceInit from a byte array, created by SpliceInit::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::SpliceInit as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID where splicing is intended
	///
	/// The returned value is a copy: changing it does not change this SpliceInit. To change this
	/// SpliceInit, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID where splicing is intended
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SpliceInit.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The amount the splice initiator is intending to add to its channel balance (splice-in)
	/// or remove from its channel balance (splice-out).
	pub fn get_funding_contribution_satoshis(&self) -> i64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_contribution_satoshis;
		*inner_val
	}
	/// The amount the splice initiator is intending to add to its channel balance (splice-in)
	/// or remove from its channel balance (splice-out).
	pub fn set_funding_contribution_satoshis(&self, val: i64) {
		self.inner.write().unwrap().funding_contribution_satoshis = val;
	}
	/// The feerate for the new funding transaction, set by the splice initiator
	pub fn get_funding_feerate_per_kw(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_feerate_per_kw;
		*inner_val
	}
	/// The feerate for the new funding transaction, set by the splice initiator
	pub fn set_funding_feerate_per_kw(&self, val: u32) {
		self.inner.write().unwrap().funding_feerate_per_kw = val;
	}
	/// The locktime for the new funding transaction
	pub fn get_locktime(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).locktime;
		*inner_val
	}
	/// The locktime for the new funding transaction
	pub fn set_locktime(&self, val: u32) {
		self.inner.write().unwrap().locktime = val;
	}
	/// The key of the sender (splice initiator) controlling the new funding transaction
	pub fn get_funding_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_pubkey;
		Clone::clone(inner_val)
	}
	/// The key of the sender (splice initiator) controlling the new funding transaction
	pub fn set_funding_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().funding_pubkey = val;
	}
	/// If set, only confirmed inputs added (by the splice acceptor) will be accepted
	pub fn get_require_confirmed_inputs(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).require_confirmed_inputs;
		inner_val.is_some()
	}
	/// If set, only confirmed inputs added (by the splice acceptor) will be accepted
	pub fn set_require_confirmed_inputs(&self, val: bool) {
		self.inner.write().unwrap().require_confirmed_inputs = if val { Some(()) } else { None };
	}
	/// Creates a copy of this SpliceInit: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A `splice_ack` message to be received by or sent to the splice initiator.
///
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SpliceAck {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::SpliceAck>,
}
impl core::fmt::Debug for SpliceAck {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SpliceAck {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SpliceAck {
	/// Constructs a new SpliceAck given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, funding_contribution_satoshis_arg: i64, funding_pubkey_arg: bitcoin::secp256k1::PublicKey, require_confirmed_inputs_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::SpliceAck {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_contribution_satoshis: funding_contribution_satoshis_arg,
			funding_pubkey: funding_pubkey_arg,
			require_confirmed_inputs: if require_confirmed_inputs_arg { Some(()) } else { None },
		}) }
	}
	/// Serialize the SpliceAck object into a byte array which can be read by SpliceAck::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a SpliceAck from a byte array, created by SpliceAck::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::SpliceAck as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID where splicing is intended
	///
	/// The returned value is a copy: changing it does not change this SpliceAck. To change this
	/// SpliceAck, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID where splicing is intended
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SpliceAck.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The amount the splice acceptor is intending to add to its channel balance (splice-in)
	/// or remove from its channel balance (splice-out).
	pub fn get_funding_contribution_satoshis(&self) -> i64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_contribution_satoshis;
		*inner_val
	}
	/// The amount the splice acceptor is intending to add to its channel balance (splice-in)
	/// or remove from its channel balance (splice-out).
	pub fn set_funding_contribution_satoshis(&self, val: i64) {
		self.inner.write().unwrap().funding_contribution_satoshis = val;
	}
	/// The key of the sender (splice acceptor) controlling the new funding transaction
	pub fn get_funding_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_pubkey;
		Clone::clone(inner_val)
	}
	/// The key of the sender (splice acceptor) controlling the new funding transaction
	pub fn set_funding_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().funding_pubkey = val;
	}
	/// If set, only confirmed inputs added (by the splice initiator) will be accepted
	pub fn get_require_confirmed_inputs(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).require_confirmed_inputs;
		inner_val.is_some()
	}
	/// If set, only confirmed inputs added (by the splice initiator) will be accepted
	pub fn set_require_confirmed_inputs(&self, val: bool) {
		self.inner.write().unwrap().require_confirmed_inputs = if val { Some(()) } else { None };
	}
	/// Creates a copy of this SpliceAck: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A `splice_locked` message to be sent to or received from a peer.
///
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SpliceLocked {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::SpliceLocked>,
}
impl core::fmt::Debug for SpliceLocked {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SpliceLocked {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SpliceLocked {
	/// Constructs a new SpliceLocked given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, splice_txid_arg: bitcoin::hash_types::Txid) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::SpliceLocked {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			splice_txid: splice_txid_arg,
		}) }
	}
	/// Serialize the SpliceLocked object into a byte array which can be read by SpliceLocked::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a SpliceLocked from a byte array, created by SpliceLocked::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::SpliceLocked as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this SpliceLocked. To change this
	/// SpliceLocked, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SpliceLocked.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The ID of the new funding transaction that has been locked
	pub fn get_splice_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).splice_txid;
		Clone::clone(inner_val)
	}
	/// The ID of the new funding transaction that has been locked
	pub fn set_splice_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().splice_txid = val;
	}
	/// Creates a copy of this SpliceLocked: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_add_input`] message for adding an input during interactive transaction construction
///
/// [`tx_add_input`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_add_input-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxAddInput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxAddInput>,
}
impl core::fmt::Debug for TxAddInput {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxAddInput {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxAddInput {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxAddInput {
	/// Constructs a new TxAddInput given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, serial_id_arg: u64, prevtx_arg: Option<bitcoin::transaction::Transaction>, prevtx_out_arg: u32, sequence_arg: u32, shared_input_txid_arg: Option<bitcoin::hash_types::Txid>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxAddInput {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			serial_id: serial_id_arg,
			prevtx: prevtx_arg.map(|inner_arg| inner_arg),
			prevtx_out: prevtx_out_arg,
			sequence: sequence_arg,
			shared_input_txid: shared_input_txid_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the TxAddInput object into a byte array which can be read by TxAddInput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxAddInput from a byte array, created by TxAddInput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxAddInput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxAddInput. To change this
	/// TxAddInput, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxAddInput.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// A randomly chosen unique identifier for this input, which is even for initiators and odd for
	/// non-initiators.
	pub fn get_serial_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).serial_id;
		*inner_val
	}
	/// A randomly chosen unique identifier for this input, which is even for initiators and odd for
	/// non-initiators.
	pub fn set_serial_id(&self, val: u64) {
		self.inner.write().unwrap().serial_id = val;
	}
	/// Serialized transaction that contains the output this input spends to verify that it is
	/// non-malleable. Omitted for shared input.
	pub fn get_prevtx(&self) -> Option<bitcoin::transaction::Transaction> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).prevtx;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Serialized transaction that contains the output this input spends to verify that it is
	/// non-malleable. Omitted for shared input.
	pub fn set_prevtx(&self, val: Option<bitcoin::transaction::Transaction>) {
		self.inner.write().unwrap().prevtx = val.map(|inner_arg| inner_arg);
	}
	/// The index of the output being spent
	pub fn get_prevtx_out(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).prevtx_out;
		*inner_val
	}
	/// The index of the output being spent
	pub fn set_prevtx_out(&self, val: u32) {
		self.inner.write().unwrap().prevtx_out = val;
	}
	/// The sequence number of this input
	pub fn get_sequence(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).sequence;
		*inner_val
	}
	/// The sequence number of this input
	pub fn set_sequence(&self, val: u32) {
		self.inner.write().unwrap().sequence = val;
	}
	/// The ID of the previous funding transaction, when it is being added as an input during splicing
	pub fn get_shared_input_txid(&self) -> Option<bitcoin::hash_types::Txid> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).shared_input_txid;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The ID of the previous funding transaction, when it is being added as an input during splicing
	pub fn set_shared_input_txid(&self, val: Option<bitcoin::hash_types::Txid>) {
		self.inner.write().unwrap().shared_input_txid = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this TxAddInput: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_add_output`] message for adding an output during interactive transaction construction.
///
/// [`tx_add_output`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_add_output-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxAddOutput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxAddOutput>,
}
impl core::fmt::Debug for TxAddOutput {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxAddOutput {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxAddOutput {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxAddOutput {
	/// Constructs a new TxAddOutput given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, serial_id_arg: u64, sats_arg: u64, script_arg: bitcoin::script::ScriptBuf) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxAddOutput {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			serial_id: serial_id_arg,
			sats: sats_arg,
			script: script_arg,
		}) }
	}
	/// Serialize the TxAddOutput object into a byte array which can be read by TxAddOutput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxAddOutput from a byte array, created by TxAddOutput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxAddOutput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxAddOutput. To change this
	/// TxAddOutput, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxAddOutput.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// A randomly chosen unique identifier for this output, which is even for initiators and odd for
	/// non-initiators.
	pub fn get_serial_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).serial_id;
		*inner_val
	}
	/// A randomly chosen unique identifier for this output, which is even for initiators and odd for
	/// non-initiators.
	pub fn set_serial_id(&self, val: u64) {
		self.inner.write().unwrap().serial_id = val;
	}
	/// The satoshi value of the output
	pub fn get_sats(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).sats;
		*inner_val
	}
	/// The satoshi value of the output
	pub fn set_sats(&self, val: u64) {
		self.inner.write().unwrap().sats = val;
	}
	/// The scriptPubKey for the output
	pub fn get_script(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).script;
		Clone::clone(inner_val)
	}
	/// The scriptPubKey for the output
	pub fn set_script(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().script = val;
	}
	/// Creates a copy of this TxAddOutput: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_remove_input`] message for removing an input during interactive transaction construction.
///
/// [`tx_remove_input`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_remove_input-and-tx_remove_output-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxRemoveInput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxRemoveInput>,
}
impl core::fmt::Debug for TxRemoveInput {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxRemoveInput {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxRemoveInput {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxRemoveInput {
	/// Constructs a new TxRemoveInput given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, serial_id_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxRemoveInput {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			serial_id: serial_id_arg,
		}) }
	}
	/// Serialize the TxRemoveInput object into a byte array which can be read by TxRemoveInput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxRemoveInput from a byte array, created by TxRemoveInput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxRemoveInput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxRemoveInput. To change this
	/// TxRemoveInput, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxRemoveInput.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The serial ID of the input to be removed
	pub fn get_serial_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).serial_id;
		*inner_val
	}
	/// The serial ID of the input to be removed
	pub fn set_serial_id(&self, val: u64) {
		self.inner.write().unwrap().serial_id = val;
	}
	/// Creates a copy of this TxRemoveInput: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_remove_output`] message for removing an output during interactive transaction construction.
///
/// [`tx_remove_output`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_remove_input-and-tx_remove_output-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxRemoveOutput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxRemoveOutput>,
}
impl core::fmt::Debug for TxRemoveOutput {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxRemoveOutput {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxRemoveOutput {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxRemoveOutput {
	/// Constructs a new TxRemoveOutput given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, serial_id_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxRemoveOutput {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			serial_id: serial_id_arg,
		}) }
	}
	/// Serialize the TxRemoveOutput object into a byte array which can be read by TxRemoveOutput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxRemoveOutput from a byte array, created by TxRemoveOutput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxRemoveOutput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxRemoveOutput. To change this
	/// TxRemoveOutput, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxRemoveOutput.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The serial ID of the output to be removed
	pub fn get_serial_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).serial_id;
		*inner_val
	}
	/// The serial ID of the output to be removed
	pub fn set_serial_id(&self, val: u64) {
		self.inner.write().unwrap().serial_id = val;
	}
	/// Creates a copy of this TxRemoveOutput: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// [`A tx_complete`] message signalling the conclusion of a peer's transaction contributions during
/// interactive transaction construction.
///
/// [`tx_complete`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_complete-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxComplete {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxComplete>,
}
impl core::fmt::Debug for TxComplete {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxComplete {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxComplete {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxComplete {
	/// Constructs a new TxComplete given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxComplete {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the TxComplete object into a byte array which can be read by TxComplete::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxComplete from a byte array, created by TxComplete::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxComplete as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxComplete. To change this
	/// TxComplete, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxComplete.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this TxComplete: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_signatures`] message containing the sender's signatures for a transaction constructed with
/// interactive transaction construction.
///
/// [`tx_signatures`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_signatures-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxSignatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxSignatures>,
}
impl core::fmt::Debug for TxSignatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxSignatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxSignatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxSignatures {
	/// Constructs a new TxSignatures given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, tx_hash_arg: bitcoin::hash_types::Txid, witnesses_arg: Vec<bitcoin::Witness>, shared_input_signature_arg: Option<bitcoin::secp256k1::ecdsa::Signature>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxSignatures {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			tx_hash: tx_hash_arg,
			witnesses: witnesses_arg.into_iter().map(|inner_arg| inner_arg).collect(),
			shared_input_signature: shared_input_signature_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the TxSignatures object into a byte array which can be read by TxSignatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxSignatures from a byte array, created by TxSignatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxSignatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxSignatures. To change this
	/// TxSignatures, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxSignatures.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The TXID
	pub fn get_tx_hash(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).tx_hash;
		Clone::clone(inner_val)
	}
	/// The TXID
	pub fn set_tx_hash(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().tx_hash = val;
	}
	/// The list of witnesses
	pub fn get_witnesses(&self) -> Vec<bitcoin::Witness> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).witnesses;
		inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// The list of witnesses
	pub fn set_witnesses(&self, val: Vec<bitcoin::Witness>) {
		self.inner.write().unwrap().witnesses = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// Optional signature for the shared input -- the previous funding outpoint -- signed by both peers
	pub fn get_shared_input_signature(&self) -> Option<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).shared_input_signature;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Optional signature for the shared input -- the previous funding outpoint -- signed by both peers
	pub fn set_shared_input_signature(&self, val: Option<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().shared_input_signature = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this TxSignatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_init_rbf`] message which initiates a replacement of the transaction after it's been
/// completed.
///
/// [`tx_init_rbf`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_init_rbf-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxInitRbf {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxInitRbf>,
}
impl core::fmt::Debug for TxInitRbf {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxInitRbf {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxInitRbf {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxInitRbf {
	/// Constructs a new TxInitRbf given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, locktime_arg: u32, feerate_sat_per_1000_weight_arg: u32, funding_output_contribution_arg: Option<i64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxInitRbf {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			locktime: locktime_arg,
			feerate_sat_per_1000_weight: feerate_sat_per_1000_weight_arg,
			funding_output_contribution: funding_output_contribution_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the TxInitRbf object into a byte array which can be read by TxInitRbf::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxInitRbf from a byte array, created by TxInitRbf::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxInitRbf as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxInitRbf. To change this
	/// TxInitRbf, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxInitRbf.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The locktime of the transaction
	pub fn get_locktime(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).locktime;
		*inner_val
	}
	/// The locktime of the transaction
	pub fn set_locktime(&self, val: u32) {
		self.inner.write().unwrap().locktime = val;
	}
	/// The feerate of the transaction
	pub fn get_feerate_sat_per_1000_weight(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).feerate_sat_per_1000_weight;
		*inner_val
	}
	/// The feerate of the transaction
	pub fn set_feerate_sat_per_1000_weight(&self, val: u32) {
		self.inner.write().unwrap().feerate_sat_per_1000_weight = val;
	}
	/// The number of satoshis the sender will contribute to or, if negative, remove from
	/// (e.g. splice-out) the funding output of the transaction
	pub fn get_funding_output_contribution(&self) -> Option<i64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_output_contribution;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The number of satoshis the sender will contribute to or, if negative, remove from
	/// (e.g. splice-out) the funding output of the transaction
	pub fn set_funding_output_contribution(&self, val: Option<i64>) {
		self.inner.write().unwrap().funding_output_contribution = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this TxInitRbf: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_ack_rbf`] message which acknowledges replacement of the transaction after it's been
/// completed.
///
/// [`tx_ack_rbf`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_ack_rbf-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxAckRbf {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxAckRbf>,
}
impl core::fmt::Debug for TxAckRbf {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxAckRbf {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxAckRbf {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxAckRbf {
	/// Constructs a new TxAckRbf given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, funding_output_contribution_arg: Option<i64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxAckRbf {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			funding_output_contribution: funding_output_contribution_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the TxAckRbf object into a byte array which can be read by TxAckRbf::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxAckRbf from a byte array, created by TxAckRbf::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxAckRbf as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxAckRbf. To change this
	/// TxAckRbf, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxAckRbf.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The number of satoshis the sender will contribute to or, if negative, remove from
	/// (e.g. splice-out) the funding output of the transaction
	pub fn get_funding_output_contribution(&self) -> Option<i64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_output_contribution;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The number of satoshis the sender will contribute to or, if negative, remove from
	/// (e.g. splice-out) the funding output of the transaction
	pub fn set_funding_output_contribution(&self, val: Option<i64>) {
		self.inner.write().unwrap().funding_output_contribution = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this TxAckRbf: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`tx_abort`] message which signals the cancellation of an in-progress transaction negotiation.
///
/// [`tx_abort`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#the-tx_abort-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TxAbort {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TxAbort>,
}
impl core::fmt::Debug for TxAbort {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxAbort {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TxAbort {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TxAbort {
	/// Constructs a new TxAbort given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, data_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TxAbort {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			data: data_arg,
		}) }
	}
	/// Serialize the TxAbort object into a byte array which can be read by TxAbort::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxAbort from a byte array, created by TxAbort::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TxAbort as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this TxAbort. To change this
	/// TxAbort, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxAbort.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Message data
	pub fn get_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).data;
		inner_val.clone()
	}
	/// Message data
	pub fn set_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().data = val;
	}
	/// Creates a copy of this TxAbort: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`shutdown`] message to be sent to or received from a peer.
///
/// [`shutdown`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#closing-initiation-shutdown
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Shutdown {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::Shutdown>,
}
impl core::fmt::Debug for Shutdown {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Shutdown {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Shutdown {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Shutdown {
	/// Constructs a new Shutdown given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, scriptpubkey_arg: bitcoin::script::ScriptBuf) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::Shutdown {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			scriptpubkey: scriptpubkey_arg,
		}) }
	}
	/// Serialize the Shutdown object into a byte array which can be read by Shutdown::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Shutdown from a byte array, created by Shutdown::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::Shutdown as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this Shutdown. To change this
	/// Shutdown, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Shutdown.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The destination of this peer's funds on closing.
	///
	/// Must be in one of these forms: P2PKH, P2SH, P2WPKH, P2WSH, P2TR.
	pub fn get_scriptpubkey(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).scriptpubkey;
		Clone::clone(inner_val)
	}
	/// The destination of this peer's funds on closing.
	///
	/// Must be in one of these forms: P2PKH, P2SH, P2WPKH, P2WSH, P2TR.
	pub fn set_scriptpubkey(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().scriptpubkey = val;
	}
	/// Creates a copy of this Shutdown: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The minimum and maximum fees which the sender is willing to place on the closing transaction.
///
/// This is provided in [`ClosingSigned`] by both sides to indicate the fee range they are willing
/// to use.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ClosingSignedFeeRange {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ClosingSignedFeeRange>,
}
impl core::fmt::Debug for ClosingSignedFeeRange {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ClosingSignedFeeRange {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ClosingSignedFeeRange {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ClosingSignedFeeRange {
	/// Constructs a new ClosingSignedFeeRange given each field
	#[uniffi::constructor]
	pub fn new(min_fee_satoshis_arg: u64, max_fee_satoshis_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ClosingSignedFeeRange {
			min_fee_satoshis: min_fee_satoshis_arg,
			max_fee_satoshis: max_fee_satoshis_arg,
		}) }
	}
	/// Serialize the ClosingSignedFeeRange object into a byte array which can be read by ClosingSignedFeeRange::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ClosingSignedFeeRange from a byte array, created by ClosingSignedFeeRange::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ClosingSignedFeeRange as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The minimum absolute fee, in satoshis, which the sender is willing to place on the closing
	/// transaction.
	pub fn get_min_fee_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).min_fee_satoshis;
		*inner_val
	}
	/// The minimum absolute fee, in satoshis, which the sender is willing to place on the closing
	/// transaction.
	pub fn set_min_fee_satoshis(&self, val: u64) {
		self.inner.write().unwrap().min_fee_satoshis = val;
	}
	/// The maximum absolute fee, in satoshis, which the sender is willing to place on the closing
	/// transaction.
	pub fn get_max_fee_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_fee_satoshis;
		*inner_val
	}
	/// The maximum absolute fee, in satoshis, which the sender is willing to place on the closing
	/// transaction.
	pub fn set_max_fee_satoshis(&self, val: u64) {
		self.inner.write().unwrap().max_fee_satoshis = val;
	}
	/// Creates a copy of this ClosingSignedFeeRange: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`closing_signed`] message to be sent to or received from a peer.
///
/// [`closing_signed`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#closing-negotiation-closing_signed
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ClosingSigned {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ClosingSigned>,
}
impl core::fmt::Debug for ClosingSigned {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ClosingSigned {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ClosingSigned {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ClosingSigned {
	/// Constructs a new ClosingSigned given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, fee_satoshis_arg: u64, signature_arg: bitcoin::secp256k1::ecdsa::Signature, fee_range_arg: Option<std::sync::Arc<crate::lightning::ln::msgs::ClosingSignedFeeRange>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ClosingSigned {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			fee_satoshis: fee_satoshis_arg,
			signature: signature_arg,
			fee_range: fee_range_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the ClosingSigned object into a byte array which can be read by ClosingSigned::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ClosingSigned from a byte array, created by ClosingSigned::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ClosingSigned as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this ClosingSigned. To change this
	/// ClosingSigned, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ClosingSigned.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The proposed total fee for the closing transaction
	pub fn get_fee_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_satoshis;
		*inner_val
	}
	/// The proposed total fee for the closing transaction
	pub fn set_fee_satoshis(&self, val: u64) {
		self.inner.write().unwrap().fee_satoshis = val;
	}
	/// A signature on the closing transaction
	pub fn get_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).signature;
		Clone::clone(inner_val)
	}
	/// A signature on the closing transaction
	pub fn set_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().signature = val;
	}
	/// The minimum and maximum fees which the sender is willing to accept, provided only by new
	/// nodes.
	///
	/// The returned value is a copy: changing it does not change this ClosingSigned. To change this
	/// ClosingSigned, pass the changed value to `set_fee_range`.
	pub fn get_fee_range(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::ClosingSignedFeeRange>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_range;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::ClosingSignedFeeRange { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The minimum and maximum fees which the sender is willing to accept, provided only by new
	/// nodes.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ClosingSigned.
	pub fn set_fee_range(&self, val: Option<std::sync::Arc<crate::lightning::ln::msgs::ClosingSignedFeeRange>>) {
		self.inner.write().unwrap().fee_range = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this ClosingSigned: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`closing_complete`] message to be sent to or received from a peer.
///
/// [`closing_complete`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#closing-negotiation-closing_complete-and-closing_sig
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ClosingComplete {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ClosingComplete>,
}
impl core::fmt::Debug for ClosingComplete {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ClosingComplete {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ClosingComplete {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ClosingComplete {
	/// Constructs a new ClosingComplete given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, closer_scriptpubkey_arg: bitcoin::script::ScriptBuf, closee_scriptpubkey_arg: bitcoin::script::ScriptBuf, fee_satoshis_arg: u64, locktime_arg: u32, closer_output_only_arg: Option<bitcoin::secp256k1::ecdsa::Signature>, closee_output_only_arg: Option<bitcoin::secp256k1::ecdsa::Signature>, closer_and_closee_outputs_arg: Option<bitcoin::secp256k1::ecdsa::Signature>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ClosingComplete {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			closer_scriptpubkey: closer_scriptpubkey_arg,
			closee_scriptpubkey: closee_scriptpubkey_arg,
			fee_satoshis: fee_satoshis_arg,
			locktime: locktime_arg,
			closer_output_only: closer_output_only_arg.map(|inner_arg| inner_arg),
			closee_output_only: closee_output_only_arg.map(|inner_arg| inner_arg),
			closer_and_closee_outputs: closer_and_closee_outputs_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the ClosingComplete object into a byte array which can be read by ClosingComplete::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ClosingComplete from a byte array, created by ClosingComplete::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ClosingComplete as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID.
	///
	/// The returned value is a copy: changing it does not change this ClosingComplete. To change this
	/// ClosingComplete, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ClosingComplete.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The destination of the closer's funds on closing.
	pub fn get_closer_scriptpubkey(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closer_scriptpubkey;
		Clone::clone(inner_val)
	}
	/// The destination of the closer's funds on closing.
	pub fn set_closer_scriptpubkey(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().closer_scriptpubkey = val;
	}
	/// The destination of the closee's funds on closing.
	pub fn get_closee_scriptpubkey(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closee_scriptpubkey;
		Clone::clone(inner_val)
	}
	/// The destination of the closee's funds on closing.
	pub fn set_closee_scriptpubkey(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().closee_scriptpubkey = val;
	}
	/// The proposed total fee for the closing transaction.
	pub fn get_fee_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_satoshis;
		*inner_val
	}
	/// The proposed total fee for the closing transaction.
	pub fn set_fee_satoshis(&self, val: u64) {
		self.inner.write().unwrap().fee_satoshis = val;
	}
	/// The locktime of the closing transaction.
	pub fn get_locktime(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).locktime;
		*inner_val
	}
	/// The locktime of the closing transaction.
	pub fn set_locktime(&self, val: u32) {
		self.inner.write().unwrap().locktime = val;
	}
	/// A signature on the closing transaction omitting the `closee` output.
	pub fn get_closer_output_only(&self) -> Option<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closer_output_only;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// A signature on the closing transaction omitting the `closee` output.
	pub fn set_closer_output_only(&self, val: Option<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().closer_output_only = val.map(|inner_arg| inner_arg);
	}
	/// A signature on the closing transaction omitting the `closer` output.
	pub fn get_closee_output_only(&self) -> Option<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closee_output_only;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// A signature on the closing transaction omitting the `closer` output.
	pub fn set_closee_output_only(&self, val: Option<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().closee_output_only = val.map(|inner_arg| inner_arg);
	}
	/// A signature on the closing transaction covering both `closer` and `closee` outputs.
	pub fn get_closer_and_closee_outputs(&self) -> Option<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closer_and_closee_outputs;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// A signature on the closing transaction covering both `closer` and `closee` outputs.
	pub fn set_closer_and_closee_outputs(&self, val: Option<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().closer_and_closee_outputs = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this ClosingComplete: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`closing_sig`] message to be sent to or received from a peer.
///
/// [`closing_sig`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#closing-negotiation-closing_complete-and-closing_sig
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ClosingSig {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ClosingSig>,
}
impl core::fmt::Debug for ClosingSig {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ClosingSig {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ClosingSig {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ClosingSig {
	/// Constructs a new ClosingSig given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, closer_scriptpubkey_arg: bitcoin::script::ScriptBuf, closee_scriptpubkey_arg: bitcoin::script::ScriptBuf, fee_satoshis_arg: u64, locktime_arg: u32, closer_output_only_arg: Option<bitcoin::secp256k1::ecdsa::Signature>, closee_output_only_arg: Option<bitcoin::secp256k1::ecdsa::Signature>, closer_and_closee_outputs_arg: Option<bitcoin::secp256k1::ecdsa::Signature>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ClosingSig {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			closer_scriptpubkey: closer_scriptpubkey_arg,
			closee_scriptpubkey: closee_scriptpubkey_arg,
			fee_satoshis: fee_satoshis_arg,
			locktime: locktime_arg,
			closer_output_only: closer_output_only_arg.map(|inner_arg| inner_arg),
			closee_output_only: closee_output_only_arg.map(|inner_arg| inner_arg),
			closer_and_closee_outputs: closer_and_closee_outputs_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the ClosingSig object into a byte array which can be read by ClosingSig::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ClosingSig from a byte array, created by ClosingSig::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ClosingSig as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID.
	///
	/// The returned value is a copy: changing it does not change this ClosingSig. To change this
	/// ClosingSig, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ClosingSig.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The destination of the closer's funds on closing.
	pub fn get_closer_scriptpubkey(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closer_scriptpubkey;
		Clone::clone(inner_val)
	}
	/// The destination of the closer's funds on closing.
	pub fn set_closer_scriptpubkey(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().closer_scriptpubkey = val;
	}
	/// The destination of the closee's funds on closing.
	pub fn get_closee_scriptpubkey(&self) -> bitcoin::script::ScriptBuf {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closee_scriptpubkey;
		Clone::clone(inner_val)
	}
	/// The destination of the closee's funds on closing.
	pub fn set_closee_scriptpubkey(&self, val: bitcoin::script::ScriptBuf) {
		self.inner.write().unwrap().closee_scriptpubkey = val;
	}
	/// The proposed total fee for the closing transaction.
	pub fn get_fee_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_satoshis;
		*inner_val
	}
	/// The proposed total fee for the closing transaction.
	pub fn set_fee_satoshis(&self, val: u64) {
		self.inner.write().unwrap().fee_satoshis = val;
	}
	/// The locktime of the closing transaction.
	pub fn get_locktime(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).locktime;
		*inner_val
	}
	/// The locktime of the closing transaction.
	pub fn set_locktime(&self, val: u32) {
		self.inner.write().unwrap().locktime = val;
	}
	/// A signature on the closing transaction omitting the `closee` output.
	pub fn get_closer_output_only(&self) -> Option<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closer_output_only;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// A signature on the closing transaction omitting the `closee` output.
	pub fn set_closer_output_only(&self, val: Option<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().closer_output_only = val.map(|inner_arg| inner_arg);
	}
	/// A signature on the closing transaction omitting the `closer` output.
	pub fn get_closee_output_only(&self) -> Option<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closee_output_only;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// A signature on the closing transaction omitting the `closer` output.
	pub fn set_closee_output_only(&self, val: Option<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().closee_output_only = val.map(|inner_arg| inner_arg);
	}
	/// A signature on the closing transaction covering both `closer` and `closee` outputs.
	pub fn get_closer_and_closee_outputs(&self) -> Option<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).closer_and_closee_outputs;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// A signature on the closing transaction covering both `closer` and `closee` outputs.
	pub fn set_closer_and_closee_outputs(&self, val: Option<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().closer_and_closee_outputs = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this ClosingSig: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`start_batch`] message to be sent to group together multiple channel messages as a single
/// logical message.
///
/// [`start_batch`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#batching-channel-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct StartBatch {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::StartBatch>,
}
impl core::fmt::Debug for StartBatch {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for StartBatch {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for StartBatch {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl StartBatch {
	/// Constructs a new StartBatch given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, batch_size_arg: u16, message_type_arg: Option<u16>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::StartBatch {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			batch_size: batch_size_arg,
			message_type: message_type_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the StartBatch object into a byte array which can be read by StartBatch::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a StartBatch from a byte array, created by StartBatch::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::StartBatch as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID of all messages in the batch.
	///
	/// The returned value is a copy: changing it does not change this StartBatch. To change this
	/// StartBatch, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID of all messages in the batch.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this StartBatch.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The number of messages to follow.
	pub fn get_batch_size(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).batch_size;
		*inner_val
	}
	/// The number of messages to follow.
	pub fn set_batch_size(&self, val: u16) {
		self.inner.write().unwrap().batch_size = val;
	}
	/// The type of all messages expected in the batch.
	pub fn get_message_type(&self) -> Option<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).message_type;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The type of all messages expected in the batch.
	pub fn set_message_type(&self, val: Option<u16>) {
		self.inner.write().unwrap().message_type = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this StartBatch: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`update_add_htlc`] message to be sent to or received from a peer.
///
/// [`update_add_htlc`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#adding-an-htlc-update_add_htlc
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UpdateAddHTLC {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UpdateAddHTLC>,
}
impl core::fmt::Debug for UpdateAddHTLC {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UpdateAddHTLC {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UpdateAddHTLC {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UpdateAddHTLC {
	/// Constructs a new UpdateAddHTLC given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, htlc_id_arg: u64, amount_msat_arg: u64, payment_hash_arg: lightning_types::payment::PaymentHash, cltv_expiry_arg: u32, skimmed_fee_msat_arg: Option<u64>, onion_routing_packet_arg: std::sync::Arc<crate::lightning::ln::msgs::OnionPacket>, blinding_point_arg: Option<bitcoin::secp256k1::PublicKey>, hold_htlc_arg: bool, accountable_arg: Option<bool>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::UpdateAddHTLC {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			htlc_id: htlc_id_arg,
			amount_msat: amount_msat_arg,
			payment_hash: payment_hash_arg,
			cltv_expiry: cltv_expiry_arg,
			skimmed_fee_msat: skimmed_fee_msat_arg.map(|inner_arg| inner_arg),
			onion_routing_packet: { let inner_lock = onion_routing_packet_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			blinding_point: blinding_point_arg.map(|inner_arg| inner_arg),
			hold_htlc: if hold_htlc_arg { Some(()) } else { None },
			accountable: accountable_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the UpdateAddHTLC object into a byte array which can be read by UpdateAddHTLC::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UpdateAddHTLC from a byte array, created by UpdateAddHTLC::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UpdateAddHTLC as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this UpdateAddHTLC. To change this
	/// UpdateAddHTLC, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateAddHTLC.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The HTLC ID
	pub fn get_htlc_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_id;
		*inner_val
	}
	/// The HTLC ID
	pub fn set_htlc_id(&self, val: u64) {
		self.inner.write().unwrap().htlc_id = val;
	}
	/// The HTLC value in milli-satoshi
	pub fn get_amount_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).amount_msat;
		*inner_val
	}
	/// The HTLC value in milli-satoshi
	pub fn set_amount_msat(&self, val: u64) {
		self.inner.write().unwrap().amount_msat = val;
	}
	/// The payment hash, the pre-image of which controls HTLC redemption
	pub fn get_payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_hash;
		Clone::clone(inner_val)
	}
	/// The payment hash, the pre-image of which controls HTLC redemption
	pub fn set_payment_hash(&self, val: lightning_types::payment::PaymentHash) {
		self.inner.write().unwrap().payment_hash = val;
	}
	/// The expiry height of the HTLC
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry;
		*inner_val
	}
	/// The expiry height of the HTLC
	pub fn set_cltv_expiry(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry = val;
	}
	/// The extra fee skimmed by the sender of this message. See
	/// [`ChannelConfig::accept_underpaying_htlcs`].
	///
	/// [`ChannelConfig::accept_underpaying_htlcs`]: crate::util::config::ChannelConfig::accept_underpaying_htlcs
	pub fn get_skimmed_fee_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).skimmed_fee_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The extra fee skimmed by the sender of this message. See
	/// [`ChannelConfig::accept_underpaying_htlcs`].
	///
	/// [`ChannelConfig::accept_underpaying_htlcs`]: crate::util::config::ChannelConfig::accept_underpaying_htlcs
	pub fn set_skimmed_fee_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().skimmed_fee_msat = val.map(|inner_arg| inner_arg);
	}
	/// The onion routing packet with encrypted data for the next hop.
	///
	/// The returned value is a copy: changing it does not change this UpdateAddHTLC. To change this
	/// UpdateAddHTLC, pass the changed value to `set_onion_routing_packet`.
	pub fn get_onion_routing_packet(&self) -> std::sync::Arc<crate::lightning::ln::msgs::OnionPacket> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).onion_routing_packet;
		std::sync::Arc::new(crate::lightning::ln::msgs::OnionPacket { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The onion routing packet with encrypted data for the next hop.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateAddHTLC.
	pub fn set_onion_routing_packet(&self, val: std::sync::Arc<crate::lightning::ln::msgs::OnionPacket>) {
		self.inner.write().unwrap().onion_routing_packet = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Provided if we are relaying or receiving a payment within a blinded path, to decrypt the onion
	/// routing packet and the recipient-provided encrypted payload within.
	pub fn get_blinding_point(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).blinding_point;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Provided if we are relaying or receiving a payment within a blinded path, to decrypt the onion
	/// routing packet and the recipient-provided encrypted payload within.
	pub fn set_blinding_point(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().blinding_point = val.map(|inner_arg| inner_arg);
	}
	/// Set to `Some` if the sender wants the receiver of this message to hold onto this HTLC until
	/// receipt of a [`ReleaseHeldHtlc`] onion message from the payment recipient.
	///
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	pub fn get_hold_htlc(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hold_htlc;
		inner_val.is_some()
	}
	/// Set to `Some` if the sender wants the receiver of this message to hold onto this HTLC until
	/// receipt of a [`ReleaseHeldHtlc`] onion message from the payment recipient.
	///
	/// [`ReleaseHeldHtlc`]: crate::onion_message::async_payments::ReleaseHeldHtlc
	pub fn set_hold_htlc(&self, val: bool) {
		self.inner.write().unwrap().hold_htlc = if val { Some(()) } else { None };
	}
	/// An experimental field indicating whether the receiving node's reputation would be held
	/// accountable for the timely resolution of the HTLC.
	///
	/// Note that this field is [`experimental`] so should not be used for forwarding decisions.
	///
	/// [`experimental`]: https://github.com/lightning/blips/blob/master/blip-0004.md
	pub fn get_accountable(&self) -> Option<bool> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).accountable;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// An experimental field indicating whether the receiving node's reputation would be held
	/// accountable for the timely resolution of the HTLC.
	///
	/// Note that this field is [`experimental`] so should not be used for forwarding decisions.
	///
	/// [`experimental`]: https://github.com/lightning/blips/blob/master/blip-0004.md
	pub fn set_accountable(&self, val: Option<bool>) {
		self.inner.write().unwrap().accountable = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this UpdateAddHTLC: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`onion message`] to be sent to or received from a peer.
///
/// [`onion message`]: https://github.com/lightning/bolts/blob/master/04-onion-routing.md#onion-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct OnionMessage {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::OnionMessage>,
}
impl core::fmt::Debug for OnionMessage {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OnionMessage {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for OnionMessage {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl OnionMessage {
	/// Constructs a new OnionMessage given each field
	#[uniffi::constructor]
	pub fn new(blinding_point_arg: bitcoin::secp256k1::PublicKey, onion_routing_packet_arg: std::sync::Arc<crate::lightning::onion_message::packet::Packet>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::OnionMessage {
			blinding_point: blinding_point_arg,
			onion_routing_packet: { let inner_lock = onion_routing_packet_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the OnionMessage object into a byte array which can be read by OnionMessage::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OnionMessage from a byte array, created by OnionMessage::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::OnionMessage as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Used in decrypting the onion packet's payload.
	pub fn get_blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).blinding_point;
		Clone::clone(inner_val)
	}
	/// Used in decrypting the onion packet's payload.
	pub fn set_blinding_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().blinding_point = val;
	}
	/// The full onion packet including hop data, pubkey, and hmac
	///
	/// The returned value is a copy: changing it does not change this OnionMessage. To change this
	/// OnionMessage, pass the changed value to `set_onion_routing_packet`.
	pub fn get_onion_routing_packet(&self) -> std::sync::Arc<crate::lightning::onion_message::packet::Packet> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).onion_routing_packet;
		std::sync::Arc::new(crate::lightning::onion_message::packet::Packet { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The full onion packet including hop data, pubkey, and hmac
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this OnionMessage.
	pub fn set_onion_routing_packet(&self, val: std::sync::Arc<crate::lightning::onion_message::packet::Packet>) {
		self.inner.write().unwrap().onion_routing_packet = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this OnionMessage: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`update_fulfill_htlc`] message to be sent to or received from a peer.
///
/// [`update_fulfill_htlc`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#removing-an-htlc-update_fulfill_htlc-update_fail_htlc-and-update_fail_malformed_htlc
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UpdateFulfillHTLC {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UpdateFulfillHTLC>,
}
impl core::fmt::Debug for UpdateFulfillHTLC {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UpdateFulfillHTLC {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UpdateFulfillHTLC {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UpdateFulfillHTLC {
	/// Constructs a new UpdateFulfillHTLC given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, htlc_id_arg: u64, payment_preimage_arg: lightning_types::payment::PaymentPreimage, attribution_data_arg: Option<std::sync::Arc<crate::lightning::ln::onion_utils::AttributionData>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::UpdateFulfillHTLC {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			htlc_id: htlc_id_arg,
			payment_preimage: payment_preimage_arg,
			attribution_data: attribution_data_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the UpdateFulfillHTLC object into a byte array which can be read by UpdateFulfillHTLC::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UpdateFulfillHTLC from a byte array, created by UpdateFulfillHTLC::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UpdateFulfillHTLC as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this UpdateFulfillHTLC. To change this
	/// UpdateFulfillHTLC, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateFulfillHTLC.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The HTLC ID
	pub fn get_htlc_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_id;
		*inner_val
	}
	/// The HTLC ID
	pub fn set_htlc_id(&self, val: u64) {
		self.inner.write().unwrap().htlc_id = val;
	}
	/// The pre-image of the payment hash, allowing HTLC redemption
	pub fn get_payment_preimage(&self) -> lightning_types::payment::PaymentPreimage {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_preimage;
		Clone::clone(inner_val)
	}
	/// The pre-image of the payment hash, allowing HTLC redemption
	pub fn set_payment_preimage(&self, val: lightning_types::payment::PaymentPreimage) {
		self.inner.write().unwrap().payment_preimage = val;
	}
	/// Optional field for attribution data that allows the sender to receive per hop HTLC hold times.
	///
	/// The returned value is a copy: changing it does not change this UpdateFulfillHTLC. To change this
	/// UpdateFulfillHTLC, pass the changed value to `set_attribution_data`.
	pub fn get_attribution_data(&self) -> Option<std::sync::Arc<crate::lightning::ln::onion_utils::AttributionData>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).attribution_data;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::onion_utils::AttributionData { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional field for attribution data that allows the sender to receive per hop HTLC hold times.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateFulfillHTLC.
	pub fn set_attribution_data(&self, val: Option<std::sync::Arc<crate::lightning::ln::onion_utils::AttributionData>>) {
		self.inner.write().unwrap().attribution_data = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this UpdateFulfillHTLC: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`peer_storage`] message that can be sent to or received from a peer.
///
/// This message is used to distribute backup data to peers.
/// If data is lost or corrupted, users can retrieve it through [`PeerStorageRetrieval`]
/// to recover critical information, such as channel states, for fund recovery.
///
/// [`peer_storage`] is used to send our own encrypted backup data to a peer.
///
/// [`peer_storage`]: https://github.com/lightning/bolts/pull/1110
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct PeerStorage {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::PeerStorage>,
}
impl core::fmt::Debug for PeerStorage {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PeerStorage {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for PeerStorage {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl PeerStorage {
	/// Constructs a new PeerStorage given each field
	#[uniffi::constructor]
	pub fn new(data_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::PeerStorage {
			data: data_arg,
		}) }
	}
	/// Serialize the PeerStorage object into a byte array which can be read by PeerStorage::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PeerStorage from a byte array, created by PeerStorage::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::PeerStorage as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Our encrypted backup data included in the msg.
	pub fn get_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).data;
		inner_val.clone()
	}
	/// Our encrypted backup data included in the msg.
	pub fn set_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().data = val;
	}
	/// Creates a copy of this PeerStorage: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`peer_storage_retrieval`] message that can be sent to or received from a peer.
///
/// This message is sent to peers for whom we store backup data.
/// If we receive this message, it indicates that the peer had stored our backup data.
/// This data can be used for fund recovery in case of data loss.
///
/// [`peer_storage_retrieval`] is used to send the most recent backup of the peer.
///
/// [`peer_storage_retrieval`]: https://github.com/lightning/bolts/pull/1110
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct PeerStorageRetrieval {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::PeerStorageRetrieval>,
}
impl core::fmt::Debug for PeerStorageRetrieval {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for PeerStorageRetrieval {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for PeerStorageRetrieval {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl PeerStorageRetrieval {
	/// Constructs a new PeerStorageRetrieval given each field
	#[uniffi::constructor]
	pub fn new(data_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::PeerStorageRetrieval {
			data: data_arg,
		}) }
	}
	/// Serialize the PeerStorageRetrieval object into a byte array which can be read by PeerStorageRetrieval::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PeerStorageRetrieval from a byte array, created by PeerStorageRetrieval::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::PeerStorageRetrieval as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Most recent peer's data included in the msg.
	pub fn get_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).data;
		inner_val.clone()
	}
	/// Most recent peer's data included in the msg.
	pub fn set_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().data = val;
	}
	/// Creates a copy of this PeerStorageRetrieval: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`update_fail_htlc`] message to be sent to or received from a peer.
///
/// [`update_fail_htlc`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#removing-an-htlc-update_fulfill_htlc-update_fail_htlc-and-update_fail_malformed_htlc
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UpdateFailHTLC {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UpdateFailHTLC>,
}
impl core::fmt::Debug for UpdateFailHTLC {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UpdateFailHTLC {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UpdateFailHTLC {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UpdateFailHTLC {
	/// Serialize the UpdateFailHTLC object into a byte array which can be read by UpdateFailHTLC::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UpdateFailHTLC from a byte array, created by UpdateFailHTLC::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UpdateFailHTLC as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this UpdateFailHTLC. To change this
	/// UpdateFailHTLC, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateFailHTLC.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The HTLC ID
	pub fn get_htlc_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_id;
		*inner_val
	}
	/// The HTLC ID
	pub fn set_htlc_id(&self, val: u64) {
		self.inner.write().unwrap().htlc_id = val;
	}
	/// Optional field for the attribution data that allows the sender to pinpoint the failing node under all conditions
	///
	/// The returned value is a copy: changing it does not change this UpdateFailHTLC. To change this
	/// UpdateFailHTLC, pass the changed value to `set_attribution_data`.
	pub fn get_attribution_data(&self) -> Option<std::sync::Arc<crate::lightning::ln::onion_utils::AttributionData>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).attribution_data;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::onion_utils::AttributionData { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Optional field for the attribution data that allows the sender to pinpoint the failing node under all conditions
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateFailHTLC.
	pub fn set_attribution_data(&self, val: Option<std::sync::Arc<crate::lightning::ln::onion_utils::AttributionData>>) {
		self.inner.write().unwrap().attribution_data = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this UpdateFailHTLC: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`update_fail_malformed_htlc`] message to be sent to or received from a peer.
///
/// [`update_fail_malformed_htlc`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#removing-an-htlc-update_fulfill_htlc-update_fail_htlc-and-update_fail_malformed_htlc
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UpdateFailMalformedHTLC {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UpdateFailMalformedHTLC>,
}
impl core::fmt::Debug for UpdateFailMalformedHTLC {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UpdateFailMalformedHTLC {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UpdateFailMalformedHTLC {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UpdateFailMalformedHTLC {
	/// Serialize the UpdateFailMalformedHTLC object into a byte array which can be read by UpdateFailMalformedHTLC::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UpdateFailMalformedHTLC from a byte array, created by UpdateFailMalformedHTLC::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UpdateFailMalformedHTLC as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this UpdateFailMalformedHTLC. To change this
	/// UpdateFailMalformedHTLC, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateFailMalformedHTLC.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The HTLC ID
	pub fn get_htlc_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_id;
		*inner_val
	}
	/// The HTLC ID
	pub fn set_htlc_id(&self, val: u64) {
		self.inner.write().unwrap().htlc_id = val;
	}
	/// The failure code
	pub fn get_failure_code(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).failure_code;
		*inner_val
	}
	/// The failure code
	pub fn set_failure_code(&self, val: u16) {
		self.inner.write().unwrap().failure_code = val;
	}
	/// Creates a copy of this UpdateFailMalformedHTLC: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`commitment_signed`] message to be sent to or received from a peer.
///
/// [`commitment_signed`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#committing-updates-so-far-commitment_signed
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct CommitmentSigned {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::CommitmentSigned>,
}
impl core::fmt::Debug for CommitmentSigned {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CommitmentSigned {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for CommitmentSigned {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl CommitmentSigned {
	/// Constructs a new CommitmentSigned given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, signature_arg: bitcoin::secp256k1::ecdsa::Signature, htlc_signatures_arg: Vec<bitcoin::secp256k1::ecdsa::Signature>, funding_txid_arg: Option<bitcoin::hash_types::Txid>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::CommitmentSigned {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			signature: signature_arg,
			htlc_signatures: htlc_signatures_arg.into_iter().map(|inner_arg| inner_arg).collect(),
			funding_txid: funding_txid_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the CommitmentSigned object into a byte array which can be read by CommitmentSigned::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a CommitmentSigned from a byte array, created by CommitmentSigned::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::CommitmentSigned as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this CommitmentSigned. To change this
	/// CommitmentSigned, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommitmentSigned.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// A signature on the commitment transaction
	pub fn get_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).signature;
		Clone::clone(inner_val)
	}
	/// A signature on the commitment transaction
	pub fn set_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().signature = val;
	}
	/// Signatures on the HTLC transactions
	pub fn get_htlc_signatures(&self) -> Vec<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_signatures;
		inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// Signatures on the HTLC transactions
	pub fn set_htlc_signatures(&self, val: Vec<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().htlc_signatures = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// The funding transaction, to discriminate among multiple pending funding transactions (e.g. in case of splicing)
	pub fn get_funding_txid(&self) -> Option<bitcoin::hash_types::Txid> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_txid;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The funding transaction, to discriminate among multiple pending funding transactions (e.g. in case of splicing)
	pub fn set_funding_txid(&self, val: Option<bitcoin::hash_types::Txid>) {
		self.inner.write().unwrap().funding_txid = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this CommitmentSigned: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`revoke_and_ack`] message to be sent to or received from a peer.
///
/// [`revoke_and_ack`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#completing-the-transition-to-the-updated-state-revoke_and_ack
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct RevokeAndACK {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::RevokeAndACK>,
}
impl core::fmt::Debug for RevokeAndACK {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RevokeAndACK {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for RevokeAndACK {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl RevokeAndACK {
	/// Constructs a new RevokeAndACK given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, per_commitment_secret_arg: crate::custom_types::Bytes32, next_per_commitment_point_arg: bitcoin::secp256k1::PublicKey, release_htlc_message_paths_arg: Vec<crate::tuples::TupleU64BlindedMessagePath>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::RevokeAndACK {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			per_commitment_secret: per_commitment_secret_arg.0,
			next_per_commitment_point: next_per_commitment_point_arg,
			release_htlc_message_paths: release_htlc_message_paths_arg.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) }).collect(),
		}) }
	}
	/// Serialize the RevokeAndACK object into a byte array which can be read by RevokeAndACK::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RevokeAndACK from a byte array, created by RevokeAndACK::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::RevokeAndACK as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this RevokeAndACK. To change this
	/// RevokeAndACK, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RevokeAndACK.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The secret corresponding to the per-commitment point
	pub fn get_per_commitment_secret(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).per_commitment_secret;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// The secret corresponding to the per-commitment point
	pub fn set_per_commitment_secret(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().per_commitment_secret = val.0;
	}
	/// The next sender-broadcast commitment transaction's per-commitment point
	pub fn get_next_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The next sender-broadcast commitment transaction's per-commitment point
	pub fn set_next_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().next_per_commitment_point = val;
	}
	/// A list of `(htlc_id, blinded_path)`. The receiver of this message will use the blinded paths
	/// as reply paths to [`HeldHtlcAvailable`] onion messages that they send to the often-offline
	/// receiver of this HTLC. The `htlc_id` is used by the receiver of this message to identify which
	/// held HTLC a given blinded path corresponds to.
	///
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	///
	/// The returned value is a copy: changing it does not change this RevokeAndACK. To change this
	/// RevokeAndACK, pass the changed value to `set_release_htlc_message_paths`.
	pub fn get_release_htlc_message_paths(&self) -> Vec<crate::tuples::TupleU64BlindedMessagePath> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).release_htlc_message_paths;
		inner_val.iter().map(|inner_val| crate::tuples::TupleU64BlindedMessagePath { a: *(&(inner_val).0), b: std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(Clone::clone((&(inner_val).1))) }), }).collect()
	}
	/// A list of `(htlc_id, blinded_path)`. The receiver of this message will use the blinded paths
	/// as reply paths to [`HeldHtlcAvailable`] onion messages that they send to the often-offline
	/// receiver of this HTLC. The `htlc_id` is used by the receiver of this message to identify which
	/// held HTLC a given blinded path corresponds to.
	///
	/// [`HeldHtlcAvailable`]: crate::onion_message::async_payments::HeldHtlcAvailable
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RevokeAndACK.
	pub fn set_release_htlc_message_paths(&self, val: Vec<crate::tuples::TupleU64BlindedMessagePath>) {
		self.inner.write().unwrap().release_htlc_message_paths = val.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) }).collect();
	}
	/// Creates a copy of this RevokeAndACK: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An [`update_fee`] message to be sent to or received from a peer
///
/// [`update_fee`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#updating-fees-update_fee
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UpdateFee {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UpdateFee>,
}
impl core::fmt::Debug for UpdateFee {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UpdateFee {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UpdateFee {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UpdateFee {
	/// Constructs a new UpdateFee given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, feerate_per_kw_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::UpdateFee {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			feerate_per_kw: feerate_per_kw_arg,
		}) }
	}
	/// Serialize the UpdateFee object into a byte array which can be read by UpdateFee::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UpdateFee from a byte array, created by UpdateFee::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UpdateFee as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this UpdateFee. To change this
	/// UpdateFee, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UpdateFee.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Fee rate per 1000-weight of the transaction
	pub fn get_feerate_per_kw(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).feerate_per_kw;
		*inner_val
	}
	/// Fee rate per 1000-weight of the transaction
	pub fn set_feerate_per_kw(&self, val: u32) {
		self.inner.write().unwrap().feerate_per_kw = val;
	}
	/// Creates a copy of this UpdateFee: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`channel_reestablish`] message to be sent to or received from a peer.
///
/// [`channel_reestablish`]: https://github.com/lightning/bolts/blob/master/02-peer-protocol.md#message-retransmission
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ChannelReestablish {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ChannelReestablish>,
}
impl core::fmt::Debug for ChannelReestablish {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelReestablish {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelReestablish {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelReestablish {
	/// Constructs a new ChannelReestablish given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, next_local_commitment_number_arg: u64, next_remote_commitment_number_arg: u64, your_last_per_commitment_secret_arg: crate::custom_types::Bytes32, my_current_per_commitment_point_arg: bitcoin::secp256k1::PublicKey, next_funding_arg: Option<std::sync::Arc<crate::lightning::ln::msgs::NextFunding>>, my_current_funding_locked_arg: Option<std::sync::Arc<crate::lightning::ln::msgs::FundingLocked>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ChannelReestablish {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			next_local_commitment_number: next_local_commitment_number_arg,
			next_remote_commitment_number: next_remote_commitment_number_arg,
			your_last_per_commitment_secret: your_last_per_commitment_secret_arg.0,
			my_current_per_commitment_point: my_current_per_commitment_point_arg,
			next_funding: next_funding_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			my_current_funding_locked: my_current_funding_locked_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}) }
	}
	/// Serialize the ChannelReestablish object into a byte array which can be read by ChannelReestablish::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelReestablish from a byte array, created by ChannelReestablish::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ChannelReestablish as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this ChannelReestablish. To change this
	/// ChannelReestablish, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelReestablish.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The next commitment number for the sender
	pub fn get_next_local_commitment_number(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_local_commitment_number;
		*inner_val
	}
	/// The next commitment number for the sender
	pub fn set_next_local_commitment_number(&self, val: u64) {
		self.inner.write().unwrap().next_local_commitment_number = val;
	}
	/// The next commitment number for the recipient
	pub fn get_next_remote_commitment_number(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_remote_commitment_number;
		*inner_val
	}
	/// The next commitment number for the recipient
	pub fn set_next_remote_commitment_number(&self, val: u64) {
		self.inner.write().unwrap().next_remote_commitment_number = val;
	}
	/// Proof that the sender knows the per-commitment secret of a specific commitment transaction
	/// belonging to the recipient
	pub fn get_your_last_per_commitment_secret(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).your_last_per_commitment_secret;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// Proof that the sender knows the per-commitment secret of a specific commitment transaction
	/// belonging to the recipient
	pub fn set_your_last_per_commitment_secret(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().your_last_per_commitment_secret = val.0;
	}
	/// The sender's per-commitment point for their current commitment transaction
	pub fn get_my_current_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).my_current_per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The sender's per-commitment point for their current commitment transaction
	pub fn set_my_current_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().my_current_per_commitment_point = val;
	}
	/// The next funding transaction ID
	///
	/// Allows peers to finalize the signing steps of an interactive transaction construction, or
	/// safely abort that transaction if it was not signed by one of the peers, who has thus already
	/// removed it from its state.
	///
	/// If we've sent `commtiment_signed` for an interactively constructed transaction
	/// during a signing session, but have not received `tx_signatures` we MUST set `next_funding`
	/// to the txid of that interactive transaction, else we MUST NOT set it.
	///
	/// See the spec for further details on this:
	///   * `channel_reestablish`-sending node: https:///github.com/lightning/bolts/blob/247e83d/02-peer-protocol.md?plain=1#L2466-L2470
	///   * `channel_reestablish`-receiving node: https:///github.com/lightning/bolts/blob/247e83d/02-peer-protocol.md?plain=1#L2520-L2531
	///
	/// The returned value is a copy: changing it does not change this ChannelReestablish. To change this
	/// ChannelReestablish, pass the changed value to `set_next_funding`.
	pub fn get_next_funding(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::NextFunding>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).next_funding;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::NextFunding { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The next funding transaction ID
	///
	/// Allows peers to finalize the signing steps of an interactive transaction construction, or
	/// safely abort that transaction if it was not signed by one of the peers, who has thus already
	/// removed it from its state.
	///
	/// If we've sent `commtiment_signed` for an interactively constructed transaction
	/// during a signing session, but have not received `tx_signatures` we MUST set `next_funding`
	/// to the txid of that interactive transaction, else we MUST NOT set it.
	///
	/// See the spec for further details on this:
	///   * `channel_reestablish`-sending node: https:///github.com/lightning/bolts/blob/247e83d/02-peer-protocol.md?plain=1#L2466-L2470
	///   * `channel_reestablish`-receiving node: https:///github.com/lightning/bolts/blob/247e83d/02-peer-protocol.md?plain=1#L2520-L2531
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelReestablish.
	pub fn set_next_funding(&self, val: Option<std::sync::Arc<crate::lightning::ln::msgs::NextFunding>>) {
		self.inner.write().unwrap().next_funding = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The last funding txid sent by the sending node, which may be:
	/// - the txid of the last `splice_locked` it sent, otherwise
	/// - the txid of the funding transaction if it sent `channel_ready`, or else
	/// - `None` if it has never sent `channel_ready` or `splice_locked`
	///
	/// Also contains a bitfield indicating which messages should be retransmitted.
	///
	/// The returned value is a copy: changing it does not change this ChannelReestablish. To change this
	/// ChannelReestablish, pass the changed value to `set_my_current_funding_locked`.
	pub fn get_my_current_funding_locked(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::FundingLocked>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).my_current_funding_locked;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::FundingLocked { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The last funding txid sent by the sending node, which may be:
	/// - the txid of the last `splice_locked` it sent, otherwise
	/// - the txid of the funding transaction if it sent `channel_ready`, or else
	/// - `None` if it has never sent `channel_ready` or `splice_locked`
	///
	/// Also contains a bitfield indicating which messages should be retransmitted.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelReestablish.
	pub fn set_my_current_funding_locked(&self, val: Option<std::sync::Arc<crate::lightning::ln::msgs::FundingLocked>>) {
		self.inner.write().unwrap().my_current_funding_locked = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// Creates a copy of this ChannelReestablish: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Information exchanged during channel reestablishment about the next funding from interactive
/// transaction construction.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct NextFunding {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::NextFunding>,
}
impl core::fmt::Debug for NextFunding {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for NextFunding {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for NextFunding {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl NextFunding {
	/// Constructs a new NextFunding given each field
	#[uniffi::constructor]
	pub fn new(txid_arg: bitcoin::hash_types::Txid, retransmit_flags_arg: u8) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::NextFunding {
			txid: txid_arg,
			retransmit_flags: retransmit_flags_arg,
		}) }
	}
	/// Serialize the NextFunding object into a byte array which can be read by NextFunding::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a NextFunding from a byte array, created by NextFunding::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::NextFunding as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The txid of the interactive transaction construction.
	pub fn get_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).txid;
		Clone::clone(inner_val)
	}
	/// The txid of the interactive transaction construction.
	pub fn set_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().txid = val;
	}
	/// A bitfield indicating which messages should be retransmitted by the receiving node.
	///
	/// See [`NextFundingFlag`] for details.
	pub fn get_retransmit_flags(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).retransmit_flags;
		*inner_val
	}
	/// A bitfield indicating which messages should be retransmitted by the receiving node.
	///
	/// See [`NextFundingFlag`] for details.
	pub fn set_retransmit_flags(&self, val: u8) {
		self.inner.write().unwrap().retransmit_flags = val;
	}
	/// Creates a copy of this NextFunding: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Sets the bit in `retransmit_flags` for retransmitting the message corresponding to `flag`.
	pub fn retransmit(&self, flag: crate::lightning::ln::msgs::NextFundingFlag) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.retransmit(flag.into_native());
		ret
	}
	/// Returns whether the message corresponding to `flag` should be retransmitted.
	pub fn should_retransmit(&self, flag: crate::lightning::ln::msgs::NextFundingFlag) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.should_retransmit(flag.into_native());
		ret
	}
}

/// Bit positions used in [`NextFunding::retransmit_flags`] for requesting message retransmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NextFundingFlag {
	/// Retransmit `commitment_signed`.
	CommitmentSigned,
}
impl NextFundingFlag {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::NextFundingFlag) -> Self {
		match native {
			lightning::ln::msgs::NextFundingFlag::CommitmentSigned => NextFundingFlag::CommitmentSigned,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of NextFundingFlag are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::msgs::NextFundingFlag {
		match self {
			NextFundingFlag::CommitmentSigned => lightning::ln::msgs::NextFundingFlag::CommitmentSigned,
		}
	}
}

/// Information exchanged during channel reestablishment about the last funding locked.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct FundingLocked {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::FundingLocked>,
}
impl core::fmt::Debug for FundingLocked {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FundingLocked {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for FundingLocked {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl FundingLocked {
	/// Constructs a new FundingLocked given each field
	#[uniffi::constructor]
	pub fn new(txid_arg: bitcoin::hash_types::Txid, retransmit_flags_arg: u8) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::FundingLocked {
			txid: txid_arg,
			retransmit_flags: retransmit_flags_arg,
		}) }
	}
	/// Serialize the FundingLocked object into a byte array which can be read by FundingLocked::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a FundingLocked from a byte array, created by FundingLocked::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::FundingLocked as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The last txid sent by the sending node, which may be either from the last `splice_locked` or
	/// for the initial funding transaction if it sent `channel_ready`.
	pub fn get_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).txid;
		Clone::clone(inner_val)
	}
	/// The last txid sent by the sending node, which may be either from the last `splice_locked` or
	/// for the initial funding transaction if it sent `channel_ready`.
	pub fn set_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().txid = val;
	}
	/// A bitfield indicating which messages should be retransmitted by the receiving node.
	///
	/// See [`FundingLockedFlags`] for details.
	pub fn get_retransmit_flags(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).retransmit_flags;
		*inner_val
	}
	/// A bitfield indicating which messages should be retransmitted by the receiving node.
	///
	/// See [`FundingLockedFlags`] for details.
	pub fn set_retransmit_flags(&self, val: u8) {
		self.inner.write().unwrap().retransmit_flags = val;
	}
	/// Creates a copy of this FundingLocked: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Sets the bit in `retransmit_flags` for retransmitting the message corresponding to `flag`.
	pub fn retransmit(&self, flag: crate::lightning::ln::msgs::FundingLockedFlags) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.retransmit(flag.into_native());
		ret
	}
	/// Returns whether the message corresponding to `flag` should be retransmitted.
	pub fn should_retransmit(&self, flag: crate::lightning::ln::msgs::FundingLockedFlags) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.should_retransmit(flag.into_native());
		ret
	}
}

/// Bit positions used in [`FundingLocked::retransmit_flags`] for requesting message retransmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FundingLockedFlags {
	/// Retransmit `announcement_signatures`.
	AnnouncementSignatures,
}
impl FundingLockedFlags {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::FundingLockedFlags) -> Self {
		match native {
			lightning::ln::msgs::FundingLockedFlags::AnnouncementSignatures => FundingLockedFlags::AnnouncementSignatures,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of FundingLockedFlags are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::msgs::FundingLockedFlags {
		match self {
			FundingLockedFlags::AnnouncementSignatures => lightning::ln::msgs::FundingLockedFlags::AnnouncementSignatures,
		}
	}
}

/// An [`announcement_signatures`] message to be sent to or received from a peer.
///
/// [`announcement_signatures`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-announcement_signatures-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct AnnouncementSignatures {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::AnnouncementSignatures>,
}
impl core::fmt::Debug for AnnouncementSignatures {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for AnnouncementSignatures {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for AnnouncementSignatures {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl AnnouncementSignatures {
	/// Constructs a new AnnouncementSignatures given each field
	#[uniffi::constructor]
	pub fn new(channel_id_arg: std::sync::Arc<crate::lightning::ln::types::ChannelId>, short_channel_id_arg: u64, node_signature_arg: bitcoin::secp256k1::ecdsa::Signature, bitcoin_signature_arg: bitcoin::secp256k1::ecdsa::Signature) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::AnnouncementSignatures {
			channel_id: { let inner_lock = channel_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			short_channel_id: short_channel_id_arg,
			node_signature: node_signature_arg,
			bitcoin_signature: bitcoin_signature_arg,
		}) }
	}
	/// Serialize the AnnouncementSignatures object into a byte array which can be read by AnnouncementSignatures::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a AnnouncementSignatures from a byte array, created by AnnouncementSignatures::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::AnnouncementSignatures as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The channel ID
	///
	/// The returned value is a copy: changing it does not change this AnnouncementSignatures. To change this
	/// AnnouncementSignatures, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> std::sync::Arc<crate::lightning::ln::types::ChannelId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The channel ID
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this AnnouncementSignatures.
	pub fn set_channel_id(&self, val: std::sync::Arc<crate::lightning::ln::types::ChannelId>) {
		self.inner.write().unwrap().channel_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The short channel ID
	pub fn get_short_channel_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id;
		*inner_val
	}
	/// The short channel ID
	pub fn set_short_channel_id(&self, val: u64) {
		self.inner.write().unwrap().short_channel_id = val;
	}
	/// A signature by the node key
	pub fn get_node_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_signature;
		Clone::clone(inner_val)
	}
	/// A signature by the node key
	pub fn set_node_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().node_signature = val;
	}
	/// A signature by the funding key
	pub fn get_bitcoin_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).bitcoin_signature;
		Clone::clone(inner_val)
	}
	/// A signature by the funding key
	pub fn set_bitcoin_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().bitcoin_signature = val;
	}
	/// Creates a copy of this AnnouncementSignatures: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An address which can be used to connect to a remote peer.
#[derive(Clone, uniffi::Enum)]
pub enum SocketAddress {
	/// An IPv4 address and port on which the peer is listening.
	TcpIpV4 {
		/// The 4-byte IPv4 address
		addr: crate::custom_types::Bytes4,
		/// The port on which the node is listening
		port: u16,
	},
	/// An IPv6 address and port on which the peer is listening.
	TcpIpV6 {
		/// The 16-byte IPv6 address
		addr: crate::custom_types::Bytes16,
		/// The port on which the node is listening
		port: u16,
	},
	/// An old-style Tor onion address/port on which the peer is listening.
	///
	/// This field is deprecated and the Tor network generally no longer supports V2 Onion
	/// addresses. Thus, the details are not parsed here.
	OnionV2(crate::custom_types::Bytes12),
	/// A new-style Tor onion address/port on which the peer is listening.
	///
	/// To create the human-readable \"hostname\", concatenate the ED25519 pubkey, checksum, and version,
	/// wrap as base32 and append \".onion\".
	OnionV3 {
		/// The ed25519 long-term public key of the peer
		ed25519_pubkey: crate::custom_types::Bytes32,
		/// The checksum of the pubkey and version, as included in the onion address
		checksum: u16,
		/// The version byte, as defined by the Tor Onion v3 spec.
		version: u8,
		/// The port on which the node is listening
		port: u16,
	},
	/// A hostname/port on which the peer is listening.
	///
	/// (Natively the `Hostname` variant: exported as `HostnameVariant`, as a variant named like its enum or
	/// like a type used by the enum's fields hides that type from them in some languages.)
	HostnameVariant {
		/// The hostname on which the node is listening.
		hostname: std::sync::Arc<crate::lightning::util::ser::Hostname>,
		/// The port on which the node is listening.
		port: u16,
	},
}
impl SocketAddress {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::SocketAddress) -> Self {
		match native {
			lightning::ln::msgs::SocketAddress::TcpIpV4 { addr, port, .. } => SocketAddress::TcpIpV4 {
				addr: crate::custom_types::Bytes4(*addr),
				port: *port,
			},
			lightning::ln::msgs::SocketAddress::TcpIpV6 { addr, port, .. } => SocketAddress::TcpIpV6 {
				addr: crate::custom_types::Bytes16(*addr),
				port: *port,
			},
			lightning::ln::msgs::SocketAddress::OnionV2(orig_a, ..) => SocketAddress::OnionV2(crate::custom_types::Bytes12(*orig_a)),
			lightning::ln::msgs::SocketAddress::OnionV3 { ed25519_pubkey, checksum, version, port, .. } => SocketAddress::OnionV3 {
				ed25519_pubkey: crate::custom_types::Bytes32(*ed25519_pubkey),
				checksum: *checksum,
				version: *version,
				port: *port,
			},
			lightning::ln::msgs::SocketAddress::Hostname { hostname, port, .. } => SocketAddress::HostnameVariant {
				hostname: std::sync::Arc::new(crate::lightning::util::ser::Hostname { inner: std::sync::RwLock::new(Clone::clone(hostname)) }),
				port: *port,
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SocketAddress are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::msgs::SocketAddress {
		match self {
			SocketAddress::TcpIpV4 { addr, port, } => lightning::ln::msgs::SocketAddress::TcpIpV4 {
				addr: addr.0,
				port: port,
			},
			SocketAddress::TcpIpV6 { addr, port, } => lightning::ln::msgs::SocketAddress::TcpIpV6 {
				addr: addr.0,
				port: port,
			},
			SocketAddress::OnionV2(orig_a) => lightning::ln::msgs::SocketAddress::OnionV2(orig_a.0),
			SocketAddress::OnionV3 { ed25519_pubkey, checksum, version, port, } => lightning::ln::msgs::SocketAddress::OnionV3 {
				ed25519_pubkey: ed25519_pubkey.0,
				checksum: checksum,
				version: version,
				port: port,
			},
			SocketAddress::HostnameVariant { hostname, port, } => lightning::ln::msgs::SocketAddress::Hostname {
				hostname: { let inner_lock = hostname.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				port: port,
			},
		}
	}
}

/// Serialize the SocketAddress into a byte array which can be read by socket_address_read
#[uniffi::export]
pub fn socket_address_write(obj: crate::lightning::ln::msgs::SocketAddress) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a SocketAddress from a byte array, created by socket_address_write
#[uniffi::export]
pub fn socket_address_read(ser: Vec<u8>) -> Result<crate::lightning::ln::msgs::SocketAddress, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::ln::msgs::SocketAddress as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::ln::msgs::SocketAddress::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Parse a SocketAddress from its string representation
#[uniffi::export]
pub fn socket_address_from_str(s: String) -> Result<crate::lightning::ln::msgs::SocketAddress, crate::lightning::ln::msgs::SocketAddressParseError> {
	match <lightning::ln::msgs::SocketAddress as core::str::FromStr>::from_str(&s) {
		Ok(res) => Ok(crate::lightning::ln::msgs::SocketAddress::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::SocketAddressParseError::from_native(&e)),
	}
}

/// Get the string representation of a SocketAddress
#[uniffi::export]
pub fn socket_address_to_str(obj: crate::lightning::ln::msgs::SocketAddress) -> String {
	format!("{}", obj.into_native())
}

/// [`SocketAddress`] error variants
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum SocketAddressParseError {
	/// Socket address (IPv4/IPv6) parsing error
	SocketAddrParse,
	/// Invalid input format
	InvalidInput,
	/// Invalid port
	InvalidPort,
	/// Invalid onion v3 address
	InvalidOnionV3,
}
impl SocketAddressParseError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::SocketAddressParseError) -> Self {
		match native {
			lightning::ln::msgs::SocketAddressParseError::SocketAddrParse => SocketAddressParseError::SocketAddrParse,
			lightning::ln::msgs::SocketAddressParseError::InvalidInput => SocketAddressParseError::InvalidInput,
			lightning::ln::msgs::SocketAddressParseError::InvalidPort => SocketAddressParseError::InvalidPort,
			lightning::ln::msgs::SocketAddressParseError::InvalidOnionV3 => SocketAddressParseError::InvalidOnionV3,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SocketAddressParseError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::msgs::SocketAddressParseError {
		match self {
			SocketAddressParseError::SocketAddrParse => lightning::ln::msgs::SocketAddressParseError::SocketAddrParse,
			SocketAddressParseError::InvalidInput => lightning::ln::msgs::SocketAddressParseError::InvalidInput,
			SocketAddressParseError::InvalidPort => lightning::ln::msgs::SocketAddressParseError::InvalidPort,
			SocketAddressParseError::InvalidOnionV3 => lightning::ln::msgs::SocketAddressParseError::InvalidOnionV3,
		}
	}
}
impl core::fmt::Display for SocketAddressParseError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for SocketAddressParseError {}

/// Get the string representation of a SocketAddressParseError
#[uniffi::export]
pub fn socket_address_parse_error_to_str(obj: crate::lightning::ln::msgs::SocketAddressParseError) -> String {
	format!("{}", obj.into_native())
}

/// Parses an OnionV3 host and port into a [`SocketAddress::OnionV3`].
///
/// The host part must end with \".onion\".
#[uniffi::export]
pub fn parse_onion_address(host: String, port: u16) -> Result<crate::lightning::ln::msgs::SocketAddress, crate::lightning::ln::msgs::SocketAddressParseError> {
	let mut ret = lightning::ln::msgs::parse_onion_address(&host, port);
	match ret {
		Ok(res) => Ok(crate::lightning::ln::msgs::SocketAddress::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::SocketAddressParseError::from_native(&e)),
	}
}

/// Represents the set of gossip messages that require a signature from a node's identity key.
#[derive(Clone, uniffi::Enum)]
pub enum UnsignedGossipMessage {
	/// An unsigned channel announcement.
	ChannelAnnouncement(std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement>),
	/// An unsigned channel update.
	ChannelUpdate(std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelUpdate>),
	/// An unsigned node announcement.
	NodeAnnouncement(std::sync::Arc<crate::lightning::ln::msgs::UnsignedNodeAnnouncement>),
}
impl UnsignedGossipMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::UnsignedGossipMessage) -> Self {
		match native {
			lightning::ln::msgs::UnsignedGossipMessage::ChannelAnnouncement(orig_a, ..) => UnsignedGossipMessage::ChannelAnnouncement(std::sync::Arc::new(crate::lightning::ln::msgs::UnsignedChannelAnnouncement { inner: std::sync::RwLock::new(Clone::clone((*orig_a))) })),
			lightning::ln::msgs::UnsignedGossipMessage::ChannelUpdate(orig_a, ..) => UnsignedGossipMessage::ChannelUpdate(std::sync::Arc::new(crate::lightning::ln::msgs::UnsignedChannelUpdate { inner: std::sync::RwLock::new(Clone::clone((*orig_a))) })),
			lightning::ln::msgs::UnsignedGossipMessage::NodeAnnouncement(orig_a, ..) => UnsignedGossipMessage::NodeAnnouncement(std::sync::Arc::new(crate::lightning::ln::msgs::UnsignedNodeAnnouncement { inner: std::sync::RwLock::new(Clone::clone((*orig_a))) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of UnsignedGossipMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native_owned(self) -> UnsignedGossipMessageOwned {
		match self {
			UnsignedGossipMessage::ChannelAnnouncement(orig_a) => UnsignedGossipMessageOwned::ChannelAnnouncement({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			UnsignedGossipMessage::ChannelUpdate(orig_a) => UnsignedGossipMessageOwned::ChannelUpdate({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			UnsignedGossipMessage::NodeAnnouncement(orig_a) => UnsignedGossipMessageOwned::NodeAnnouncement({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}
/// The owned form of UnsignedGossipMessage, from which the native enum (which holds references) is borrowed
pub(crate) enum UnsignedGossipMessageOwned {
	ChannelAnnouncement(lightning::ln::msgs::UnsignedChannelAnnouncement),
	ChannelUpdate(lightning::ln::msgs::UnsignedChannelUpdate),
	NodeAnnouncement(lightning::ln::msgs::UnsignedNodeAnnouncement),
}
impl UnsignedGossipMessageOwned {
	#[allow(unused)]
	pub(crate) fn as_native(&self) -> lightning::ln::msgs::UnsignedGossipMessage<'_> {
		match self {
			UnsignedGossipMessageOwned::ChannelAnnouncement(orig_a) => lightning::ln::msgs::UnsignedGossipMessage::ChannelAnnouncement(orig_a),
			UnsignedGossipMessageOwned::ChannelUpdate(orig_a) => lightning::ln::msgs::UnsignedGossipMessage::ChannelUpdate(orig_a),
			UnsignedGossipMessageOwned::NodeAnnouncement(orig_a) => lightning::ln::msgs::UnsignedGossipMessage::NodeAnnouncement(orig_a),
		}
	}
}

/// Serialize the UnsignedGossipMessage into a byte array which can be read by unsigned_gossip_message_read
#[uniffi::export]
pub fn unsigned_gossip_message_write(obj: crate::lightning::ln::msgs::UnsignedGossipMessage) -> Vec<u8> {
	let owned_obj = obj.into_native_owned();
	lightning::util::ser::Writeable::encode(&owned_obj.as_native())
}

/// The unsigned part of a [`node_announcement`] message.
///
/// [`node_announcement`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-node_announcement-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UnsignedNodeAnnouncement {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UnsignedNodeAnnouncement>,
}
impl core::fmt::Debug for UnsignedNodeAnnouncement {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UnsignedNodeAnnouncement {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UnsignedNodeAnnouncement {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UnsignedNodeAnnouncement {
	/// Constructs a new UnsignedNodeAnnouncement given each field
	#[uniffi::constructor]
	pub fn new(features_arg: std::sync::Arc<crate::lightning_types::features::NodeFeatures>, timestamp_arg: u32, node_id_arg: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, rgb_arg: crate::custom_types::Bytes3, alias_arg: std::sync::Arc<crate::lightning::routing::gossip::NodeAlias>, addresses_arg: Vec<crate::lightning::ln::msgs::SocketAddress>, excess_address_data_arg: Vec<u8>, excess_data_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::UnsignedNodeAnnouncement {
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			timestamp: timestamp_arg,
			node_id: { let inner_lock = node_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			rgb: rgb_arg.0,
			alias: { let inner_lock = alias_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			addresses: addresses_arg.into_iter().map(|inner_arg| inner_arg.into_native()).collect(),
			excess_address_data: excess_address_data_arg,
			excess_data: excess_data_arg,
		}) }
	}
	/// Serialize the UnsignedNodeAnnouncement object into a byte array which can be read by UnsignedNodeAnnouncement::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UnsignedNodeAnnouncement from a byte array, created by UnsignedNodeAnnouncement::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UnsignedNodeAnnouncement as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The advertised features
	///
	/// The returned value is a copy: changing it does not change this UnsignedNodeAnnouncement. To change this
	/// UnsignedNodeAnnouncement, pass the changed value to `set_features`.
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).features;
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The advertised features
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedNodeAnnouncement.
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::NodeFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// A strictly monotonic announcement counter, with gaps allowed
	pub fn get_timestamp(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).timestamp;
		*inner_val
	}
	/// A strictly monotonic announcement counter, with gaps allowed
	pub fn set_timestamp(&self, val: u32) {
		self.inner.write().unwrap().timestamp = val;
	}
	/// The `node_id` this announcement originated from (don't rebroadcast the `node_announcement` back
	/// to this node).
	///
	/// The returned value is a copy: changing it does not change this UnsignedNodeAnnouncement. To change this
	/// UnsignedNodeAnnouncement, pass the changed value to `set_node_id`.
	pub fn get_node_id(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_id;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The `node_id` this announcement originated from (don't rebroadcast the `node_announcement` back
	/// to this node).
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedNodeAnnouncement.
	pub fn set_node_id(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		self.inner.write().unwrap().node_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// An RGB color for UI purposes
	pub fn get_rgb(&self) -> crate::custom_types::Bytes3 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).rgb;
		crate::custom_types::Bytes3(*inner_val)
	}
	/// An RGB color for UI purposes
	pub fn set_rgb(&self, val: crate::custom_types::Bytes3) {
		self.inner.write().unwrap().rgb = val.0;
	}
	/// An alias, for UI purposes.
	///
	/// This should be sanitized before use. There is no guarantee of uniqueness.
	///
	/// The returned value is a copy: changing it does not change this UnsignedNodeAnnouncement. To change this
	/// UnsignedNodeAnnouncement, pass the changed value to `set_alias`.
	pub fn get_alias(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeAlias> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).alias;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeAlias { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// An alias, for UI purposes.
	///
	/// This should be sanitized before use. There is no guarantee of uniqueness.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedNodeAnnouncement.
	pub fn set_alias(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeAlias>) {
		self.inner.write().unwrap().alias = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// List of addresses on which this node is reachable
	///
	/// The returned value is a copy: changing it does not change this UnsignedNodeAnnouncement. To change this
	/// UnsignedNodeAnnouncement, pass the changed value to `set_addresses`.
	pub fn get_addresses(&self) -> Vec<crate::lightning::ln::msgs::SocketAddress> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).addresses;
		inner_val.iter().map(|inner_val| crate::lightning::ln::msgs::SocketAddress::from_native(inner_val)).collect()
	}
	/// List of addresses on which this node is reachable
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedNodeAnnouncement.
	pub fn set_addresses(&self, val: Vec<crate::lightning::ln::msgs::SocketAddress>) {
		self.inner.write().unwrap().addresses = val.into_iter().map(|inner_arg| inner_arg.into_native()).collect();
	}
	/// Excess address data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new address types are added to the lightning gossip protocol.
	pub fn get_excess_address_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).excess_address_data;
		inner_val.clone()
	}
	/// Excess address data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new address types are added to the lightning gossip protocol.
	pub fn set_excess_address_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().excess_address_data = val;
	}
	/// Excess data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new fields are added to the lightning gossip protocol.
	pub fn get_excess_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).excess_data;
		inner_val.clone()
	}
	/// Excess data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new fields are added to the lightning gossip protocol.
	pub fn set_excess_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().excess_data = val;
	}
	/// Creates a copy of this UnsignedNodeAnnouncement: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`node_announcement`] message to be sent to or received from a peer.
///
/// [`node_announcement`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-node_announcement-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct NodeAnnouncement {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::NodeAnnouncement>,
}
impl core::fmt::Debug for NodeAnnouncement {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for NodeAnnouncement {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for NodeAnnouncement {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl NodeAnnouncement {
	/// Constructs a new NodeAnnouncement given each field
	#[uniffi::constructor]
	pub fn new(signature_arg: bitcoin::secp256k1::ecdsa::Signature, contents_arg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedNodeAnnouncement>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::NodeAnnouncement {
			signature: signature_arg,
			contents: { let inner_lock = contents_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the NodeAnnouncement object into a byte array which can be read by NodeAnnouncement::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a NodeAnnouncement from a byte array, created by NodeAnnouncement::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::NodeAnnouncement as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The signature by the node key
	pub fn get_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).signature;
		Clone::clone(inner_val)
	}
	/// The signature by the node key
	pub fn set_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().signature = val;
	}
	/// The actual content of the announcement
	///
	/// The returned value is a copy: changing it does not change this NodeAnnouncement. To change this
	/// NodeAnnouncement, pass the changed value to `set_contents`.
	pub fn get_contents(&self) -> std::sync::Arc<crate::lightning::ln::msgs::UnsignedNodeAnnouncement> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).contents;
		std::sync::Arc::new(crate::lightning::ln::msgs::UnsignedNodeAnnouncement { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The actual content of the announcement
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this NodeAnnouncement.
	pub fn set_contents(&self, val: std::sync::Arc<crate::lightning::ln::msgs::UnsignedNodeAnnouncement>) {
		self.inner.write().unwrap().contents = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this NodeAnnouncement: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The unsigned part of a [`channel_announcement`] message.
///
/// [`channel_announcement`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-channel_announcement-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UnsignedChannelAnnouncement {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UnsignedChannelAnnouncement>,
}
impl core::fmt::Debug for UnsignedChannelAnnouncement {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UnsignedChannelAnnouncement {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UnsignedChannelAnnouncement {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UnsignedChannelAnnouncement {
	/// Constructs a new UnsignedChannelAnnouncement given each field
	#[uniffi::constructor]
	pub fn new(features_arg: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>, chain_hash_arg: bitcoin::constants::ChainHash, short_channel_id_arg: u64, node_id_1_arg: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, node_id_2_arg: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, bitcoin_key_1_arg: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, bitcoin_key_2_arg: std::sync::Arc<crate::lightning::routing::gossip::NodeId>, excess_data_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::UnsignedChannelAnnouncement {
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			chain_hash: chain_hash_arg,
			short_channel_id: short_channel_id_arg,
			node_id_1: { let inner_lock = node_id_1_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			node_id_2: { let inner_lock = node_id_2_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			bitcoin_key_1: { let inner_lock = bitcoin_key_1_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			bitcoin_key_2: { let inner_lock = bitcoin_key_2_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			excess_data: excess_data_arg,
		}) }
	}
	/// Serialize the UnsignedChannelAnnouncement object into a byte array which can be read by UnsignedChannelAnnouncement::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UnsignedChannelAnnouncement from a byte array, created by UnsignedChannelAnnouncement::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UnsignedChannelAnnouncement as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The advertised channel features
	///
	/// The returned value is a copy: changing it does not change this UnsignedChannelAnnouncement. To change this
	/// UnsignedChannelAnnouncement, pass the changed value to `set_features`.
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).features;
		std::sync::Arc::new(crate::lightning_types::features::ChannelFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The advertised channel features
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedChannelAnnouncement.
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::ChannelFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The genesis hash of the blockchain where the channel is to be opened
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain where the channel is to be opened
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// The short channel ID
	pub fn get_short_channel_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id;
		*inner_val
	}
	/// The short channel ID
	pub fn set_short_channel_id(&self, val: u64) {
		self.inner.write().unwrap().short_channel_id = val;
	}
	/// One of the two `node_id`s which are endpoints of this channel
	///
	/// The returned value is a copy: changing it does not change this UnsignedChannelAnnouncement. To change this
	/// UnsignedChannelAnnouncement, pass the changed value to `set_node_id_1`.
	pub fn get_node_id_1(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_id_1;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// One of the two `node_id`s which are endpoints of this channel
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedChannelAnnouncement.
	pub fn set_node_id_1(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		self.inner.write().unwrap().node_id_1 = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The other of the two `node_id`s which are endpoints of this channel
	///
	/// The returned value is a copy: changing it does not change this UnsignedChannelAnnouncement. To change this
	/// UnsignedChannelAnnouncement, pass the changed value to `set_node_id_2`.
	pub fn get_node_id_2(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_id_2;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The other of the two `node_id`s which are endpoints of this channel
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedChannelAnnouncement.
	pub fn set_node_id_2(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		self.inner.write().unwrap().node_id_2 = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The funding key for the first node
	///
	/// The returned value is a copy: changing it does not change this UnsignedChannelAnnouncement. To change this
	/// UnsignedChannelAnnouncement, pass the changed value to `set_bitcoin_key_1`.
	pub fn get_bitcoin_key_1(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).bitcoin_key_1;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The funding key for the first node
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedChannelAnnouncement.
	pub fn set_bitcoin_key_1(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		self.inner.write().unwrap().bitcoin_key_1 = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The funding key for the second node
	///
	/// The returned value is a copy: changing it does not change this UnsignedChannelAnnouncement. To change this
	/// UnsignedChannelAnnouncement, pass the changed value to `set_bitcoin_key_2`.
	pub fn get_bitcoin_key_2(&self) -> std::sync::Arc<crate::lightning::routing::gossip::NodeId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).bitcoin_key_2;
		std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The funding key for the second node
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this UnsignedChannelAnnouncement.
	pub fn set_bitcoin_key_2(&self, val: std::sync::Arc<crate::lightning::routing::gossip::NodeId>) {
		self.inner.write().unwrap().bitcoin_key_2 = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Excess data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new fields are added to the lightning gossip protocol.
	pub fn get_excess_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).excess_data;
		inner_val.clone()
	}
	/// Excess data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new fields are added to the lightning gossip protocol.
	pub fn set_excess_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().excess_data = val;
	}
	/// Creates a copy of this UnsignedChannelAnnouncement: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`channel_announcement`] message to be sent to or received from a peer.
///
/// [`channel_announcement`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-channel_announcement-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ChannelAnnouncement {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ChannelAnnouncement>,
}
impl core::fmt::Debug for ChannelAnnouncement {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelAnnouncement {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelAnnouncement {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelAnnouncement {
	/// Constructs a new ChannelAnnouncement given each field
	#[uniffi::constructor]
	pub fn new(node_signature_1_arg: bitcoin::secp256k1::ecdsa::Signature, node_signature_2_arg: bitcoin::secp256k1::ecdsa::Signature, bitcoin_signature_1_arg: bitcoin::secp256k1::ecdsa::Signature, bitcoin_signature_2_arg: bitcoin::secp256k1::ecdsa::Signature, contents_arg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ChannelAnnouncement {
			node_signature_1: node_signature_1_arg,
			node_signature_2: node_signature_2_arg,
			bitcoin_signature_1: bitcoin_signature_1_arg,
			bitcoin_signature_2: bitcoin_signature_2_arg,
			contents: { let inner_lock = contents_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the ChannelAnnouncement object into a byte array which can be read by ChannelAnnouncement::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelAnnouncement from a byte array, created by ChannelAnnouncement::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ChannelAnnouncement as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Authentication of the announcement by the first public node
	pub fn get_node_signature_1(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_signature_1;
		Clone::clone(inner_val)
	}
	/// Authentication of the announcement by the first public node
	pub fn set_node_signature_1(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().node_signature_1 = val;
	}
	/// Authentication of the announcement by the second public node
	pub fn get_node_signature_2(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).node_signature_2;
		Clone::clone(inner_val)
	}
	/// Authentication of the announcement by the second public node
	pub fn set_node_signature_2(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().node_signature_2 = val;
	}
	/// Proof of funding UTXO ownership by the first public node
	pub fn get_bitcoin_signature_1(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).bitcoin_signature_1;
		Clone::clone(inner_val)
	}
	/// Proof of funding UTXO ownership by the first public node
	pub fn set_bitcoin_signature_1(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().bitcoin_signature_1 = val;
	}
	/// Proof of funding UTXO ownership by the second public node
	pub fn get_bitcoin_signature_2(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).bitcoin_signature_2;
		Clone::clone(inner_val)
	}
	/// Proof of funding UTXO ownership by the second public node
	pub fn set_bitcoin_signature_2(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().bitcoin_signature_2 = val;
	}
	/// The actual announcement
	///
	/// The returned value is a copy: changing it does not change this ChannelAnnouncement. To change this
	/// ChannelAnnouncement, pass the changed value to `set_contents`.
	pub fn get_contents(&self) -> std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).contents;
		std::sync::Arc::new(crate::lightning::ln::msgs::UnsignedChannelAnnouncement { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The actual announcement
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelAnnouncement.
	pub fn set_contents(&self, val: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement>) {
		self.inner.write().unwrap().contents = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this ChannelAnnouncement: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The unsigned part of a [`channel_update`] message.
///
/// [`channel_update`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-channel_update-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct UnsignedChannelUpdate {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::UnsignedChannelUpdate>,
}
impl core::fmt::Debug for UnsignedChannelUpdate {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for UnsignedChannelUpdate {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for UnsignedChannelUpdate {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl UnsignedChannelUpdate {
	/// Constructs a new UnsignedChannelUpdate given each field
	#[uniffi::constructor]
	pub fn new(chain_hash_arg: bitcoin::constants::ChainHash, short_channel_id_arg: u64, timestamp_arg: u32, message_flags_arg: u8, channel_flags_arg: u8, cltv_expiry_delta_arg: u16, htlc_minimum_msat_arg: u64, htlc_maximum_msat_arg: u64, fee_base_msat_arg: u32, fee_proportional_millionths_arg: u32, excess_data_arg: Vec<u8>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::UnsignedChannelUpdate {
			chain_hash: chain_hash_arg,
			short_channel_id: short_channel_id_arg,
			timestamp: timestamp_arg,
			message_flags: message_flags_arg,
			channel_flags: channel_flags_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg,
			htlc_maximum_msat: htlc_maximum_msat_arg,
			fee_base_msat: fee_base_msat_arg,
			fee_proportional_millionths: fee_proportional_millionths_arg,
			excess_data: excess_data_arg,
		}) }
	}
	/// Serialize the UnsignedChannelUpdate object into a byte array which can be read by UnsignedChannelUpdate::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a UnsignedChannelUpdate from a byte array, created by UnsignedChannelUpdate::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::UnsignedChannelUpdate as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The genesis hash of the blockchain where the channel is to be opened
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain where the channel is to be opened
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// The short channel ID
	pub fn get_short_channel_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_id;
		*inner_val
	}
	/// The short channel ID
	pub fn set_short_channel_id(&self, val: u64) {
		self.inner.write().unwrap().short_channel_id = val;
	}
	/// A strictly monotonic announcement counter, with gaps allowed, specific to this channel
	pub fn get_timestamp(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).timestamp;
		*inner_val
	}
	/// A strictly monotonic announcement counter, with gaps allowed, specific to this channel
	pub fn set_timestamp(&self, val: u32) {
		self.inner.write().unwrap().timestamp = val;
	}
	/// Flags pertaining to this message.
	pub fn get_message_flags(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).message_flags;
		*inner_val
	}
	/// Flags pertaining to this message.
	pub fn set_message_flags(&self, val: u8) {
		self.inner.write().unwrap().message_flags = val;
	}
	/// Flags pertaining to the channel, including to which direction in the channel this update
	/// applies and whether the direction is currently able to forward HTLCs.
	pub fn get_channel_flags(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_flags;
		*inner_val
	}
	/// Flags pertaining to the channel, including to which direction in the channel this update
	/// applies and whether the direction is currently able to forward HTLCs.
	pub fn set_channel_flags(&self, val: u8) {
		self.inner.write().unwrap().channel_flags = val;
	}
	/// The number of blocks such that if:
	/// `incoming_htlc.cltv_expiry < outgoing_htlc.cltv_expiry + cltv_expiry_delta`
	/// then we need to fail the HTLC backwards. When forwarding an HTLC, `cltv_expiry_delta` determines
	/// the outgoing HTLC's maximum `cltv_expiry` value -- so, if an incoming HTLC comes in with a
	/// `cltv_expiry` of 100000, and the node we're forwarding to has a `cltv_expiry_delta` value of 10,
	/// then we'll check that the outgoing HTLC's `cltv_expiry` value is at most 99990 before
	/// forwarding. Note that the HTLC sender is the one who originally sets this value when
	/// constructing the route.
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry_delta;
		*inner_val
	}
	/// The number of blocks such that if:
	/// `incoming_htlc.cltv_expiry < outgoing_htlc.cltv_expiry + cltv_expiry_delta`
	/// then we need to fail the HTLC backwards. When forwarding an HTLC, `cltv_expiry_delta` determines
	/// the outgoing HTLC's maximum `cltv_expiry` value -- so, if an incoming HTLC comes in with a
	/// `cltv_expiry` of 100000, and the node we're forwarding to has a `cltv_expiry_delta` value of 10,
	/// then we'll check that the outgoing HTLC's `cltv_expiry` value is at most 99990 before
	/// forwarding. Note that the HTLC sender is the one who originally sets this value when
	/// constructing the route.
	pub fn set_cltv_expiry_delta(&self, val: u16) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// The minimum HTLC size incoming to sender, in milli-satoshi
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_minimum_msat;
		*inner_val
	}
	/// The minimum HTLC size incoming to sender, in milli-satoshi
	pub fn set_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_minimum_msat = val;
	}
	/// The maximum HTLC value incoming to sender, in milli-satoshi.
	///
	/// This used to be optional.
	pub fn get_htlc_maximum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_maximum_msat;
		*inner_val
	}
	/// The maximum HTLC value incoming to sender, in milli-satoshi.
	///
	/// This used to be optional.
	pub fn set_htlc_maximum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_maximum_msat = val;
	}
	/// The base HTLC fee charged by sender, in milli-satoshi
	pub fn get_fee_base_msat(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_base_msat;
		*inner_val
	}
	/// The base HTLC fee charged by sender, in milli-satoshi
	pub fn set_fee_base_msat(&self, val: u32) {
		self.inner.write().unwrap().fee_base_msat = val;
	}
	/// The amount to fee multiplier, in micro-satoshi
	pub fn get_fee_proportional_millionths(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).fee_proportional_millionths;
		*inner_val
	}
	/// The amount to fee multiplier, in micro-satoshi
	pub fn set_fee_proportional_millionths(&self, val: u32) {
		self.inner.write().unwrap().fee_proportional_millionths = val;
	}
	/// Excess data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new fields are added to the lightning gossip protocol.
	pub fn get_excess_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).excess_data;
		inner_val.clone()
	}
	/// Excess data which was signed as a part of the message which we do not (yet) understand how
	/// to decode.
	///
	/// This is stored to ensure forward-compatibility as new fields are added to the lightning gossip protocol.
	pub fn set_excess_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().excess_data = val;
	}
	/// Creates a copy of this UnsignedChannelUpdate: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`channel_update`] message to be sent to or received from a peer.
///
/// [`channel_update`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-channel_update-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ChannelUpdate {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ChannelUpdate>,
}
impl core::fmt::Debug for ChannelUpdate {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelUpdate {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelUpdate {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelUpdate {
	/// Constructs a new ChannelUpdate given each field
	#[uniffi::constructor]
	pub fn new(signature_arg: bitcoin::secp256k1::ecdsa::Signature, contents_arg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelUpdate>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ChannelUpdate {
			signature: signature_arg,
			contents: { let inner_lock = contents_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the ChannelUpdate object into a byte array which can be read by ChannelUpdate::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelUpdate from a byte array, created by ChannelUpdate::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ChannelUpdate as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// A signature of the channel update
	pub fn get_signature(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).signature;
		Clone::clone(inner_val)
	}
	/// A signature of the channel update
	pub fn set_signature(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().signature = val;
	}
	/// The actual channel update
	///
	/// The returned value is a copy: changing it does not change this ChannelUpdate. To change this
	/// ChannelUpdate, pass the changed value to `set_contents`.
	pub fn get_contents(&self) -> std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelUpdate> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).contents;
		std::sync::Arc::new(crate::lightning::ln::msgs::UnsignedChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The actual channel update
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelUpdate.
	pub fn set_contents(&self, val: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelUpdate>) {
		self.inner.write().unwrap().contents = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this ChannelUpdate: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`query_channel_range`] message is used to query a peer for channel
/// UTXOs in a range of blocks. The recipient of a query makes a best
/// effort to reply to the query using one or more [`ReplyChannelRange`]
/// messages.
///
/// [`query_channel_range`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-query_channel_range-and-reply_channel_range-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct QueryChannelRange {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::QueryChannelRange>,
}
impl core::fmt::Debug for QueryChannelRange {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for QueryChannelRange {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for QueryChannelRange {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl QueryChannelRange {
	/// Constructs a new QueryChannelRange given each field
	#[uniffi::constructor]
	pub fn new(chain_hash_arg: bitcoin::constants::ChainHash, first_blocknum_arg: u32, number_of_blocks_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::QueryChannelRange {
			chain_hash: chain_hash_arg,
			first_blocknum: first_blocknum_arg,
			number_of_blocks: number_of_blocks_arg,
		}) }
	}
	/// Serialize the QueryChannelRange object into a byte array which can be read by QueryChannelRange::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a QueryChannelRange from a byte array, created by QueryChannelRange::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::QueryChannelRange as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The genesis hash of the blockchain being queried
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain being queried
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// The height of the first block for the channel UTXOs being queried
	pub fn get_first_blocknum(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).first_blocknum;
		*inner_val
	}
	/// The height of the first block for the channel UTXOs being queried
	pub fn set_first_blocknum(&self, val: u32) {
		self.inner.write().unwrap().first_blocknum = val;
	}
	/// The number of blocks to include in the query results
	pub fn get_number_of_blocks(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).number_of_blocks;
		*inner_val
	}
	/// The number of blocks to include in the query results
	pub fn set_number_of_blocks(&self, val: u32) {
		self.inner.write().unwrap().number_of_blocks = val;
	}
	/// Creates a copy of this QueryChannelRange: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Calculates the overflow safe ending block height for the query.
	///
	/// Overflow returns `0xffffffff`, otherwise returns `first_blocknum + number_of_blocks`.
	pub fn end_blocknum(&self) -> u32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.end_blocknum();
		ret
	}
}

/// A [`reply_channel_range`] message is a reply to a [`QueryChannelRange`]
/// message.
///
/// Multiple `reply_channel_range` messages can be sent in reply
/// to a single [`QueryChannelRange`] message. The query recipient makes a
/// best effort to respond based on their local network view which may
/// not be a perfect view of the network. The `short_channel_id`s in the
/// reply are encoded. We only support `encoding_type=0` uncompressed
/// serialization and do not support `encoding_type=1` zlib serialization.
///
/// [`reply_channel_range`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-query_channel_range-and-reply_channel_range-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ReplyChannelRange {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ReplyChannelRange>,
}
impl core::fmt::Debug for ReplyChannelRange {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ReplyChannelRange {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ReplyChannelRange {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ReplyChannelRange {
	/// Constructs a new ReplyChannelRange given each field
	#[uniffi::constructor]
	pub fn new(chain_hash_arg: bitcoin::constants::ChainHash, first_blocknum_arg: u32, number_of_blocks_arg: u32, sync_complete_arg: bool, short_channel_ids_arg: Vec<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ReplyChannelRange {
			chain_hash: chain_hash_arg,
			first_blocknum: first_blocknum_arg,
			number_of_blocks: number_of_blocks_arg,
			sync_complete: sync_complete_arg,
			short_channel_ids: short_channel_ids_arg.into_iter().map(|inner_arg| inner_arg).collect(),
		}) }
	}
	/// Serialize the ReplyChannelRange object into a byte array which can be read by ReplyChannelRange::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ReplyChannelRange from a byte array, created by ReplyChannelRange::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ReplyChannelRange as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The genesis hash of the blockchain being queried
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain being queried
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// The height of the first block in the range of the reply
	pub fn get_first_blocknum(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).first_blocknum;
		*inner_val
	}
	/// The height of the first block in the range of the reply
	pub fn set_first_blocknum(&self, val: u32) {
		self.inner.write().unwrap().first_blocknum = val;
	}
	/// The number of blocks included in the range of the reply
	pub fn get_number_of_blocks(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).number_of_blocks;
		*inner_val
	}
	/// The number of blocks included in the range of the reply
	pub fn set_number_of_blocks(&self, val: u32) {
		self.inner.write().unwrap().number_of_blocks = val;
	}
	/// True when this is the final reply for a query
	pub fn get_sync_complete(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).sync_complete;
		*inner_val
	}
	/// True when this is the final reply for a query
	pub fn set_sync_complete(&self, val: bool) {
		self.inner.write().unwrap().sync_complete = val;
	}
	/// The `short_channel_id`s in the channel range
	pub fn get_short_channel_ids(&self) -> Vec<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_ids;
		inner_val.iter().map(|inner_val| *inner_val).collect()
	}
	/// The `short_channel_id`s in the channel range
	pub fn set_short_channel_ids(&self, val: Vec<u64>) {
		self.inner.write().unwrap().short_channel_ids = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// Creates a copy of this ReplyChannelRange: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`query_short_channel_ids`] message is used to query a peer for
/// routing gossip messages related to one or more `short_channel_id`s.
///
/// The query recipient will reply with the latest, if available,
/// [`ChannelAnnouncement`], [`ChannelUpdate`] and [`NodeAnnouncement`] messages
/// it maintains for the requested `short_channel_id`s followed by a
/// [`ReplyShortChannelIdsEnd`] message. The `short_channel_id`s sent in
/// this query are encoded. We only support `encoding_type=0` uncompressed
/// serialization and do not support `encoding_type=1` zlib serialization.
///
/// [`query_short_channel_ids`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-query_short_channel_idsreply_short_channel_ids_end-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct QueryShortChannelIds {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::QueryShortChannelIds>,
}
impl core::fmt::Debug for QueryShortChannelIds {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for QueryShortChannelIds {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for QueryShortChannelIds {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl QueryShortChannelIds {
	/// Constructs a new QueryShortChannelIds given each field
	#[uniffi::constructor]
	pub fn new(chain_hash_arg: bitcoin::constants::ChainHash, short_channel_ids_arg: Vec<u64>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::QueryShortChannelIds {
			chain_hash: chain_hash_arg,
			short_channel_ids: short_channel_ids_arg.into_iter().map(|inner_arg| inner_arg).collect(),
		}) }
	}
	/// Serialize the QueryShortChannelIds object into a byte array which can be read by QueryShortChannelIds::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a QueryShortChannelIds from a byte array, created by QueryShortChannelIds::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::QueryShortChannelIds as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The genesis hash of the blockchain being queried
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain being queried
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// The short_channel_ids that are being queried
	pub fn get_short_channel_ids(&self) -> Vec<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).short_channel_ids;
		inner_val.iter().map(|inner_val| *inner_val).collect()
	}
	/// The short_channel_ids that are being queried
	pub fn set_short_channel_ids(&self, val: Vec<u64>) {
		self.inner.write().unwrap().short_channel_ids = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// Creates a copy of this QueryShortChannelIds: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`reply_short_channel_ids_end`] message is sent as a reply to a
/// message. The query recipient makes a best
/// effort to respond based on their local network view which may not be
/// a perfect view of the network.
///
/// [`reply_short_channel_ids_end`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-query_short_channel_idsreply_short_channel_ids_end-messages
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ReplyShortChannelIdsEnd {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::ReplyShortChannelIdsEnd>,
}
impl core::fmt::Debug for ReplyShortChannelIdsEnd {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ReplyShortChannelIdsEnd {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ReplyShortChannelIdsEnd {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ReplyShortChannelIdsEnd {
	/// Constructs a new ReplyShortChannelIdsEnd given each field
	#[uniffi::constructor]
	pub fn new(chain_hash_arg: bitcoin::constants::ChainHash, full_information_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::ReplyShortChannelIdsEnd {
			chain_hash: chain_hash_arg,
			full_information: full_information_arg,
		}) }
	}
	/// Serialize the ReplyShortChannelIdsEnd object into a byte array which can be read by ReplyShortChannelIdsEnd::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ReplyShortChannelIdsEnd from a byte array, created by ReplyShortChannelIdsEnd::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::ReplyShortChannelIdsEnd as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The genesis hash of the blockchain that was queried
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain that was queried
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// Indicates if the query recipient maintains up-to-date channel
	/// information for the `chain_hash`
	pub fn get_full_information(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).full_information;
		*inner_val
	}
	/// Indicates if the query recipient maintains up-to-date channel
	/// information for the `chain_hash`
	pub fn set_full_information(&self, val: bool) {
		self.inner.write().unwrap().full_information = val;
	}
	/// Creates a copy of this ReplyShortChannelIdsEnd: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A [`gossip_timestamp_filter`] message is used by a node to request
/// gossip relay for messages in the requested time range when the
/// `gossip_queries` feature has been negotiated.
///
/// [`gossip_timestamp_filter`]: https://github.com/lightning/bolts/blob/master/07-routing-gossip.md#the-gossip_timestamp_filter-message
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct GossipTimestampFilter {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::GossipTimestampFilter>,
}
impl core::fmt::Debug for GossipTimestampFilter {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for GossipTimestampFilter {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for GossipTimestampFilter {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl GossipTimestampFilter {
	/// Constructs a new GossipTimestampFilter given each field
	#[uniffi::constructor]
	pub fn new(chain_hash_arg: bitcoin::constants::ChainHash, first_timestamp_arg: u32, timestamp_range_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::GossipTimestampFilter {
			chain_hash: chain_hash_arg,
			first_timestamp: first_timestamp_arg,
			timestamp_range: timestamp_range_arg,
		}) }
	}
	/// Serialize the GossipTimestampFilter object into a byte array which can be read by GossipTimestampFilter::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a GossipTimestampFilter from a byte array, created by GossipTimestampFilter::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::GossipTimestampFilter as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The genesis hash of the blockchain for channel and node information
	pub fn get_chain_hash(&self) -> bitcoin::constants::ChainHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).chain_hash;
		Clone::clone(inner_val)
	}
	/// The genesis hash of the blockchain for channel and node information
	pub fn set_chain_hash(&self, val: bitcoin::constants::ChainHash) {
		self.inner.write().unwrap().chain_hash = val;
	}
	/// The starting unix timestamp
	pub fn get_first_timestamp(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).first_timestamp;
		*inner_val
	}
	/// The starting unix timestamp
	pub fn set_first_timestamp(&self, val: u32) {
		self.inner.write().unwrap().first_timestamp = val;
	}
	/// The range of information in seconds
	pub fn get_timestamp_range(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).timestamp_range;
		*inner_val
	}
	/// The range of information in seconds
	pub fn set_timestamp_range(&self, val: u32) {
		self.inner.write().unwrap().timestamp_range = val;
	}
	/// Creates a copy of this GossipTimestampFilter: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Used to put an error message in a [`LightningError`].
#[derive(Clone, uniffi::Enum)]
pub enum ErrorAction {
	/// The peer took some action which made us think they were useless. Disconnect them.
	DisconnectPeer {
		/// An error message which we should make an effort to send before we disconnect.
		msg: Option<std::sync::Arc<crate::lightning::ln::msgs::ErrorMessage>>,
	},
	/// The peer did something incorrect. Tell them without closing any channels and disconnect them.
	DisconnectPeerWithWarning {
		/// A warning message which we should make an effort to send before we disconnect.
		msg: std::sync::Arc<crate::lightning::ln::msgs::WarningMessage>,
	},
	/// The peer did something harmless that we weren't able to process, just log and ignore
	IgnoreError,
	/// The peer did something harmless that we weren't able to meaningfully process.
	/// If the error is logged, log it at the given level.
	IgnoreAndLog(crate::lightning::util::logger::Level),
	/// The peer provided us with a gossip message which we'd already seen. In most cases this
	/// should be ignored, but it may result in the message being forwarded if it is a duplicate of
	/// our own channel announcements.
	IgnoreDuplicateGossip,
	/// The peer did something incorrect. Tell them.
	SendErrorMessage {
		/// The message to send.
		msg: std::sync::Arc<crate::lightning::ln::msgs::ErrorMessage>,
	},
	/// The peer did something incorrect. Tell them without closing any channels.
	SendWarningMessage {
		/// The message to send.
		msg: std::sync::Arc<crate::lightning::ln::msgs::WarningMessage>,
		/// The peer may have done something harmless that we weren't able to meaningfully process,
		/// though we should still tell them about it.
		/// If this event is logged, log it at the given level.
		log_level: crate::lightning::util::logger::Level,
	},
}
impl ErrorAction {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::ErrorAction) -> Self {
		match native {
			lightning::ln::msgs::ErrorAction::DisconnectPeer { msg, .. } => ErrorAction::DisconnectPeer {
				msg: msg.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::ErrorMessage { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning::ln::msgs::ErrorAction::DisconnectPeerWithWarning { msg, .. } => ErrorAction::DisconnectPeerWithWarning {
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::WarningMessage { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::ErrorAction::IgnoreError => ErrorAction::IgnoreError,
			lightning::ln::msgs::ErrorAction::IgnoreAndLog(orig_a, ..) => ErrorAction::IgnoreAndLog(crate::lightning::util::logger::Level::from_native(orig_a)),
			lightning::ln::msgs::ErrorAction::IgnoreDuplicateGossip => ErrorAction::IgnoreDuplicateGossip,
			lightning::ln::msgs::ErrorAction::SendErrorMessage { msg, .. } => ErrorAction::SendErrorMessage {
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ErrorMessage { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::ErrorAction::SendWarningMessage { msg, log_level, .. } => ErrorAction::SendWarningMessage {
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::WarningMessage { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
				log_level: crate::lightning::util::logger::Level::from_native(log_level),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of ErrorAction are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::msgs::ErrorAction {
		match self {
			ErrorAction::DisconnectPeer { msg, } => lightning::ln::msgs::ErrorAction::DisconnectPeer {
				msg: msg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
			ErrorAction::DisconnectPeerWithWarning { msg, } => lightning::ln::msgs::ErrorAction::DisconnectPeerWithWarning {
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			ErrorAction::IgnoreError => lightning::ln::msgs::ErrorAction::IgnoreError,
			ErrorAction::IgnoreAndLog(orig_a) => lightning::ln::msgs::ErrorAction::IgnoreAndLog(orig_a.into_native()),
			ErrorAction::IgnoreDuplicateGossip => lightning::ln::msgs::ErrorAction::IgnoreDuplicateGossip,
			ErrorAction::SendErrorMessage { msg, } => lightning::ln::msgs::ErrorAction::SendErrorMessage {
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			ErrorAction::SendWarningMessage { msg, log_level, } => lightning::ln::msgs::ErrorAction::SendWarningMessage {
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				log_level: log_level.into_native(),
			},
		}
	}
}

/// An Err type for failure to process messages.
///
/// (Natively a struct, mapped as a single-variant error enum - named after the struct, its
/// fields those of the variant `Struct` - so that trait implementations can raise it.)
#[derive(Clone, uniffi::Error)]
pub enum LightningError {
	/// The LightningError (which is a struct natively: this variant has no native name)
	Struct {
		/// A human-readable message describing the error
		err: String,
		/// The action which should be taken against the offending peer.
		action: crate::lightning::ln::msgs::ErrorAction,
	},
}
impl LightningError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::LightningError) -> Self {
		LightningError::Struct {
			err: (&native.err).clone(),
			action: crate::lightning::ln::msgs::ErrorAction::from_native((&native.action)),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::msgs::LightningError {
		let LightningError::Struct { err, action, } = self;
		lightning::ln::msgs::LightningError {
			err: err,
			action: action.into_native(),
		}
	}
}
impl core::fmt::Display for LightningError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("LightningError")
	}
}
impl core::fmt::Debug for LightningError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for LightningError {}

/// Struct used to return values from [`RevokeAndACK`] messages, containing a bunch of commitment
/// transaction updates if they were pending.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct CommitmentUpdate {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::CommitmentUpdate>,
}
impl core::fmt::Debug for CommitmentUpdate {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CommitmentUpdate {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for CommitmentUpdate {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl CommitmentUpdate {
	/// Constructs a new CommitmentUpdate given each field
	#[uniffi::constructor]
	pub fn new(update_add_htlcs_arg: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateAddHTLC>>, update_fulfill_htlcs_arg: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFulfillHTLC>>, update_fail_htlcs_arg: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFailHTLC>>, update_fail_malformed_htlcs_arg: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFailMalformedHTLC>>, update_fee_arg: Option<std::sync::Arc<crate::lightning::ln::msgs::UpdateFee>>, commitment_signed_arg: Vec<std::sync::Arc<crate::lightning::ln::msgs::CommitmentSigned>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::CommitmentUpdate {
			update_add_htlcs: update_add_htlcs_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			update_fulfill_htlcs: update_fulfill_htlcs_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			update_fail_htlcs: update_fail_htlcs_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			update_fail_malformed_htlcs: update_fail_malformed_htlcs_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			update_fee: update_fee_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			commitment_signed: commitment_signed_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
		}) }
	}
	/// `update_add_htlc` messages which should be sent
	///
	/// The returned value is a copy: changing it does not change this CommitmentUpdate. To change this
	/// CommitmentUpdate, pass the changed value to `set_update_add_htlcs`.
	pub fn get_update_add_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateAddHTLC>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).update_add_htlcs;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::UpdateAddHTLC { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// `update_add_htlc` messages which should be sent
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommitmentUpdate.
	pub fn set_update_add_htlcs(&self, val: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateAddHTLC>>) {
		self.inner.write().unwrap().update_add_htlcs = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// `update_fulfill_htlc` messages which should be sent
	///
	/// The returned value is a copy: changing it does not change this CommitmentUpdate. To change this
	/// CommitmentUpdate, pass the changed value to `set_update_fulfill_htlcs`.
	pub fn get_update_fulfill_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFulfillHTLC>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).update_fulfill_htlcs;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFulfillHTLC { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// `update_fulfill_htlc` messages which should be sent
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommitmentUpdate.
	pub fn set_update_fulfill_htlcs(&self, val: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFulfillHTLC>>) {
		self.inner.write().unwrap().update_fulfill_htlcs = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// `update_fail_htlc` messages which should be sent
	///
	/// The returned value is a copy: changing it does not change this CommitmentUpdate. To change this
	/// CommitmentUpdate, pass the changed value to `set_update_fail_htlcs`.
	pub fn get_update_fail_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFailHTLC>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).update_fail_htlcs;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFailHTLC { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// `update_fail_htlc` messages which should be sent
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommitmentUpdate.
	pub fn set_update_fail_htlcs(&self, val: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFailHTLC>>) {
		self.inner.write().unwrap().update_fail_htlcs = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// `update_fail_malformed_htlc` messages which should be sent
	///
	/// The returned value is a copy: changing it does not change this CommitmentUpdate. To change this
	/// CommitmentUpdate, pass the changed value to `set_update_fail_malformed_htlcs`.
	pub fn get_update_fail_malformed_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFailMalformedHTLC>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).update_fail_malformed_htlcs;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFailMalformedHTLC { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// `update_fail_malformed_htlc` messages which should be sent
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommitmentUpdate.
	pub fn set_update_fail_malformed_htlcs(&self, val: Vec<std::sync::Arc<crate::lightning::ln::msgs::UpdateFailMalformedHTLC>>) {
		self.inner.write().unwrap().update_fail_malformed_htlcs = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// An `update_fee` message which should be sent
	///
	/// The returned value is a copy: changing it does not change this CommitmentUpdate. To change this
	/// CommitmentUpdate, pass the changed value to `set_update_fee`.
	pub fn get_update_fee(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::UpdateFee>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).update_fee;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFee { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// An `update_fee` message which should be sent
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommitmentUpdate.
	pub fn set_update_fee(&self, val: Option<std::sync::Arc<crate::lightning::ln::msgs::UpdateFee>>) {
		self.inner.write().unwrap().update_fee = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// `commitment_signed` messages which should be sent
	///
	/// The returned value is a copy: changing it does not change this CommitmentUpdate. To change this
	/// CommitmentUpdate, pass the changed value to `set_commitment_signed`.
	pub fn get_commitment_signed(&self) -> Vec<std::sync::Arc<crate::lightning::ln::msgs::CommitmentSigned>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).commitment_signed;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::CommitmentSigned { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// `commitment_signed` messages which should be sent
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CommitmentUpdate.
	pub fn set_commitment_signed(&self, val: Vec<std::sync::Arc<crate::lightning::ln::msgs::CommitmentSigned>>) {
		self.inner.write().unwrap().commitment_signed = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// Creates a copy of this CommitmentUpdate: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An event generated by a [`BaseMessageHandler`] which indicates a message should be sent to a
/// peer (or broadcast to most peers).
///
/// These events are handled by [`PeerManager::process_events`] if you are using a [`PeerManager`].
///
/// [`PeerManager::process_events`]: crate::ln::peer_handler::PeerManager::process_events
/// [`PeerManager`]: crate::ln::peer_handler::PeerManager
#[derive(Clone, uniffi::Enum)]
pub enum MessageSendEvent {
	/// Used to indicate that we've accepted a channel open and should send the accept_channel
	/// message provided to the given peer.
	SendAcceptChannel {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::AcceptChannel>,
	},
	/// Used to indicate that we've accepted a V2 channel open and should send the accept_channel2
	/// message provided to the given peer.
	SendAcceptChannelV2 {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::AcceptChannelV2>,
	},
	/// Used to indicate that we've initiated a channel open and should send the open_channel
	/// message provided to the given peer.
	SendOpenChannel {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::OpenChannel>,
	},
	/// Used to indicate that we've initiated a V2 channel open and should send the open_channel2
	/// message provided to the given peer.
	SendOpenChannelV2 {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::OpenChannelV2>,
	},
	/// Used to indicate that a funding_created message should be sent to the peer with the given node_id.
	SendFundingCreated {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::FundingCreated>,
	},
	/// Used to indicate that a funding_signed message should be sent to the peer with the given node_id.
	SendFundingSigned {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::FundingSigned>,
	},
	/// Used to indicate that a stfu message should be sent to the peer with the given node id.
	SendStfu {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::Stfu>,
	},
	/// Used to indicate that a splice_init message should be sent to the peer with the given node id.
	SendSpliceInit {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceInit>,
	},
	/// Used to indicate that a splice_ack message should be sent to the peer with the given node id.
	SendSpliceAck {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceAck>,
	},
	/// Used to indicate that a splice_locked message should be sent to the peer with the given node id.
	SendSpliceLocked {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceLocked>,
	},
	/// Used to indicate that a tx_add_input message should be sent to the peer with the given node_id.
	SendTxAddInput {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxAddInput>,
	},
	/// Used to indicate that a tx_add_output message should be sent to the peer with the given node_id.
	SendTxAddOutput {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxAddOutput>,
	},
	/// Used to indicate that a tx_remove_input message should be sent to the peer with the given node_id.
	SendTxRemoveInput {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxRemoveInput>,
	},
	/// Used to indicate that a tx_remove_output message should be sent to the peer with the given node_id.
	SendTxRemoveOutput {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxRemoveOutput>,
	},
	/// Used to indicate that a tx_complete message should be sent to the peer with the given node_id.
	SendTxComplete {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxComplete>,
	},
	/// Used to indicate that a tx_signatures message should be sent to the peer with the given node_id.
	SendTxSignatures {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxSignatures>,
	},
	/// Used to indicate that a tx_init_rbf message should be sent to the peer with the given node_id.
	SendTxInitRbf {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxInitRbf>,
	},
	/// Used to indicate that a tx_ack_rbf message should be sent to the peer with the given node_id.
	SendTxAckRbf {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxAckRbf>,
	},
	/// Used to indicate that a tx_abort message should be sent to the peer with the given node_id.
	SendTxAbort {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::TxAbort>,
	},
	/// Used to indicate that a channel_ready message should be sent to the peer with the given node_id.
	SendChannelReady {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelReady>,
	},
	/// Used to indicate that an announcement_signatures message should be sent to the peer with the given node_id.
	SendAnnouncementSignatures {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::AnnouncementSignatures>,
	},
	/// Used to indicate that a series of HTLC update messages, as well as a commitment_signed
	///
	/// (documentation truncated - see the rust-lightning documentation)
	UpdateHTLCs {
		node_id: bitcoin::secp256k1::PublicKey,
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		updates: std::sync::Arc<crate::lightning::ln::msgs::CommitmentUpdate>,
	},
	/// Used to indicate that a revoke_and_ack message should be sent to the peer with the given node_id.
	SendRevokeAndACK {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::RevokeAndACK>,
	},
	/// Used to indicate that a closing_signed message should be sent to the peer with the given node_id.
	SendClosingSigned {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::ClosingSigned>,
	},
	/// Used to indicate that a shutdown message should be sent to the peer with the given node_id.
	SendShutdown {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::Shutdown>,
	},
	/// Used to indicate that a channel_reestablish message should be sent to the peer with the given node_id.
	SendChannelReestablish {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelReestablish>,
	},
	/// Used to send a channel_announcement and channel_update to a specific peer, likely on
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SendChannelAnnouncement {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>,
		update_msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>,
	},
	/// Used to indicate that a channel_announcement and channel_update should be broadcast to all
	///
	/// (documentation truncated - see the rust-lightning documentation)
	BroadcastChannelAnnouncement {
		msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>,
		update_msg: Option<std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>>,
	},
	/// Used to indicate that a channel_update should be broadcast to all peers.
	BroadcastChannelUpdate {
		msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>,
		node_id_1: std::sync::Arc<crate::lightning::routing::gossip::NodeId>,
		node_id_2: std::sync::Arc<crate::lightning::routing::gossip::NodeId>,
	},
	/// Used to indicate that a node_announcement should be broadcast to all peers.
	BroadcastNodeAnnouncement {
		msg: std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>,
	},
	/// Used to indicate that a channel_update should be sent to a single peer.
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SendChannelUpdate {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>,
	},
	/// Broadcast an error downstream to be handled
	HandleError {
		node_id: bitcoin::secp256k1::PublicKey,
		action: crate::lightning::ln::msgs::ErrorAction,
	},
	/// Query a peer for channels with funding transaction UTXOs in a block range.
	SendChannelRangeQuery {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::QueryChannelRange>,
	},
	/// Request routing gossip messages from a peer for a list of channels identified by
	/// their short_channel_ids.
	SendShortIdsQuery {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::QueryShortChannelIds>,
	},
	/// Sends a reply to a channel range query. This may be one of several SendReplyChannelRange events
	/// emitted during processing of the query.
	SendReplyChannelRange {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::ReplyChannelRange>,
	},
	/// Sends a timestamp filter for inbound gossip. This should be sent on each new connection to
	/// enable receiving gossip messages from the peer.
	SendGossipTimestampFilter {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::GossipTimestampFilter>,
	},
	/// Sends a channel partner Peer Storage of our backup which they should store.
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SendPeerStorage {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::PeerStorage>,
	},
	/// Sends a channel partner their own peer storage which we store and update when they send
	/// a [`PeerStorage`].
	SendPeerStorageRetrieval {
		node_id: bitcoin::secp256k1::PublicKey,
		msg: std::sync::Arc<crate::lightning::ln::msgs::PeerStorageRetrieval>,
	},
}
impl MessageSendEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::msgs::MessageSendEvent) -> Self {
		match native {
			lightning::ln::msgs::MessageSendEvent::SendAcceptChannel { node_id, msg, .. } => MessageSendEvent::SendAcceptChannel {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::AcceptChannel { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendAcceptChannelV2 { node_id, msg, .. } => MessageSendEvent::SendAcceptChannelV2 {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::AcceptChannelV2 { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendOpenChannel { node_id, msg, .. } => MessageSendEvent::SendOpenChannel {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::OpenChannel { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendOpenChannelV2 { node_id, msg, .. } => MessageSendEvent::SendOpenChannelV2 {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::OpenChannelV2 { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendFundingCreated { node_id, msg, .. } => MessageSendEvent::SendFundingCreated {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::FundingCreated { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendFundingSigned { node_id, msg, .. } => MessageSendEvent::SendFundingSigned {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::FundingSigned { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendStfu { node_id, msg, .. } => MessageSendEvent::SendStfu {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::Stfu { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendSpliceInit { node_id, msg, .. } => MessageSendEvent::SendSpliceInit {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::SpliceInit { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendSpliceAck { node_id, msg, .. } => MessageSendEvent::SendSpliceAck {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::SpliceAck { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendSpliceLocked { node_id, msg, .. } => MessageSendEvent::SendSpliceLocked {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::SpliceLocked { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxAddInput { node_id, msg, .. } => MessageSendEvent::SendTxAddInput {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxAddInput { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxAddOutput { node_id, msg, .. } => MessageSendEvent::SendTxAddOutput {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxAddOutput { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxRemoveInput { node_id, msg, .. } => MessageSendEvent::SendTxRemoveInput {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxRemoveInput { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxRemoveOutput { node_id, msg, .. } => MessageSendEvent::SendTxRemoveOutput {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxRemoveOutput { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxComplete { node_id, msg, .. } => MessageSendEvent::SendTxComplete {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxComplete { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxSignatures { node_id, msg, .. } => MessageSendEvent::SendTxSignatures {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxSignatures { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxInitRbf { node_id, msg, .. } => MessageSendEvent::SendTxInitRbf {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxInitRbf { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxAckRbf { node_id, msg, .. } => MessageSendEvent::SendTxAckRbf {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxAckRbf { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendTxAbort { node_id, msg, .. } => MessageSendEvent::SendTxAbort {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::TxAbort { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendChannelReady { node_id, msg, .. } => MessageSendEvent::SendChannelReady {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelReady { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendAnnouncementSignatures { node_id, msg, .. } => MessageSendEvent::SendAnnouncementSignatures {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::AnnouncementSignatures { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::UpdateHTLCs { node_id, channel_id, updates, .. } => MessageSendEvent::UpdateHTLCs {
				node_id: Clone::clone(node_id),
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				updates: std::sync::Arc::new(crate::lightning::ln::msgs::CommitmentUpdate { inner: std::sync::RwLock::new(Clone::clone(updates)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendRevokeAndACK { node_id, msg, .. } => MessageSendEvent::SendRevokeAndACK {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::RevokeAndACK { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendClosingSigned { node_id, msg, .. } => MessageSendEvent::SendClosingSigned {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ClosingSigned { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendShutdown { node_id, msg, .. } => MessageSendEvent::SendShutdown {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::Shutdown { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendChannelReestablish { node_id, msg, .. } => MessageSendEvent::SendChannelReestablish {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelReestablish { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendChannelAnnouncement { node_id, msg, update_msg, .. } => MessageSendEvent::SendChannelAnnouncement {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelAnnouncement { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
				update_msg: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(update_msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::BroadcastChannelAnnouncement { msg, update_msg, .. } => MessageSendEvent::BroadcastChannelAnnouncement {
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelAnnouncement { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
				update_msg: update_msg.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning::ln::msgs::MessageSendEvent::BroadcastChannelUpdate { msg, node_id_1, node_id_2, .. } => MessageSendEvent::BroadcastChannelUpdate {
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
				node_id_1: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(node_id_1)) }),
				node_id_2: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(node_id_2)) }),
			},
			lightning::ln::msgs::MessageSendEvent::BroadcastNodeAnnouncement { msg, .. } => MessageSendEvent::BroadcastNodeAnnouncement {
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::NodeAnnouncement { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendChannelUpdate { node_id, msg, .. } => MessageSendEvent::SendChannelUpdate {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::HandleError { node_id, action, .. } => MessageSendEvent::HandleError {
				node_id: Clone::clone(node_id),
				action: crate::lightning::ln::msgs::ErrorAction::from_native(action),
			},
			lightning::ln::msgs::MessageSendEvent::SendChannelRangeQuery { node_id, msg, .. } => MessageSendEvent::SendChannelRangeQuery {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::QueryChannelRange { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendShortIdsQuery { node_id, msg, .. } => MessageSendEvent::SendShortIdsQuery {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::QueryShortChannelIds { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendReplyChannelRange { node_id, msg, .. } => MessageSendEvent::SendReplyChannelRange {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::ReplyChannelRange { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendGossipTimestampFilter { node_id, msg, .. } => MessageSendEvent::SendGossipTimestampFilter {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::GossipTimestampFilter { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendPeerStorage { node_id, msg, .. } => MessageSendEvent::SendPeerStorage {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::PeerStorage { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			lightning::ln::msgs::MessageSendEvent::SendPeerStorageRetrieval { node_id, msg, .. } => MessageSendEvent::SendPeerStorageRetrieval {
				node_id: Clone::clone(node_id),
				msg: std::sync::Arc::new(crate::lightning::ln::msgs::PeerStorageRetrieval { inner: std::sync::RwLock::new(Clone::clone(msg)) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of MessageSendEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::msgs::MessageSendEvent {
		match self {
			MessageSendEvent::SendAcceptChannel { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendAcceptChannel {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendAcceptChannelV2 { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendAcceptChannelV2 {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendOpenChannel { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendOpenChannel {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendOpenChannelV2 { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendOpenChannelV2 {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendFundingCreated { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendFundingCreated {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendFundingSigned { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendFundingSigned {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendStfu { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendStfu {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendSpliceInit { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendSpliceInit {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendSpliceAck { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendSpliceAck {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendSpliceLocked { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendSpliceLocked {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxAddInput { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxAddInput {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxAddOutput { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxAddOutput {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxRemoveInput { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxRemoveInput {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxRemoveOutput { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxRemoveOutput {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxComplete { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxComplete {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxSignatures { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxSignatures {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxInitRbf { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxInitRbf {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxAckRbf { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxAckRbf {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendTxAbort { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendTxAbort {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendChannelReady { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendChannelReady {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendAnnouncementSignatures { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendAnnouncementSignatures {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::UpdateHTLCs { node_id, channel_id, updates, } => lightning::ln::msgs::MessageSendEvent::UpdateHTLCs {
				node_id: node_id,
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				updates: { let inner_lock = updates.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendRevokeAndACK { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendRevokeAndACK {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendClosingSigned { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendClosingSigned {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendShutdown { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendShutdown {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendChannelReestablish { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendChannelReestablish {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendChannelAnnouncement { node_id, msg, update_msg, } => lightning::ln::msgs::MessageSendEvent::SendChannelAnnouncement {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				update_msg: { let inner_lock = update_msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::BroadcastChannelAnnouncement { msg, update_msg, } => lightning::ln::msgs::MessageSendEvent::BroadcastChannelAnnouncement {
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				update_msg: update_msg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
			MessageSendEvent::BroadcastChannelUpdate { msg, node_id_1, node_id_2, } => lightning::ln::msgs::MessageSendEvent::BroadcastChannelUpdate {
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				node_id_1: { let inner_lock = node_id_1.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				node_id_2: { let inner_lock = node_id_2.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::BroadcastNodeAnnouncement { msg, } => lightning::ln::msgs::MessageSendEvent::BroadcastNodeAnnouncement {
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendChannelUpdate { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendChannelUpdate {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::HandleError { node_id, action, } => lightning::ln::msgs::MessageSendEvent::HandleError {
				node_id: node_id,
				action: action.into_native(),
			},
			MessageSendEvent::SendChannelRangeQuery { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendChannelRangeQuery {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendShortIdsQuery { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendShortIdsQuery {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendReplyChannelRange { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendReplyChannelRange {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendGossipTimestampFilter { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendGossipTimestampFilter {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendPeerStorage { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendPeerStorage {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			MessageSendEvent::SendPeerStorageRetrieval { node_id, msg, } => lightning::ln::msgs::MessageSendEvent::SendPeerStorageRetrieval {
				node_id: node_id,
				msg: { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
		}
	}
}

/// A trait to describe an object which handles when peers connect + disconnect and generates
/// outbound messages.
///
/// It acts as a supertrait for all the P2P message handlers and can contribute to the
/// [`InitFeatures`] which we send to peers or decide to refuse connection to peers.
///
/// (This is the interface implementations of BaseMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyBaseMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyBaseMessageHandler`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait BaseMessageHandler: Send + Sync {
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent>;
	/// Indicates a connection to the peer failed/an existing connection was lost.
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey);
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures>;
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures>;
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of BaseMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct BaseMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn BaseMessageHandler>,
}
impl lightning::ln::msgs::BaseMessageHandler for BaseMessageHandlerAdapter {
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		let mut ret = self.inner.get_and_clear_pending_msg_events();
		ret.into_iter().map(|inner_arg| inner_arg.into_native()).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = self.inner.peer_disconnected(their_node_id);
		ret
	}
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		let mut ret = self.inner.provided_node_features();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		let mut ret = self.inner.provided_init_features(their_node_id);
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		let mut ret = self.inner.peer_connected(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::Init { inner: std::sync::RwLock::new(Clone::clone(msg)) }), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of BaseMessageHandler an [`AnyBaseMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`BaseMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a BaseMessageHandler is instantiated with (through the [`AnyBaseMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum BaseMessageHandlerImpl {
	/// A [`crate::lightning::chain::chainmonitor::ChainMonitor`]
	ChainMonitor(std::sync::Arc<crate::lightning::chain::chainmonitor::ChainMonitor>),
	/// A [`crate::lightning::ln::channelmanager::ChannelManager`]
	ChannelManager(std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>),
	/// A [`crate::lightning::ln::peer_handler::ErroringMessageHandler`]
	ErroringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::ErroringMessageHandler>),
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A [`crate::lightning::onion_message::messenger::OnionMessenger`]
	OnionMessenger(std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessenger>),
	/// A [`crate::lightning::routing::gossip::P2PGossipSync`]
	P2PGossipSync(std::sync::Arc<crate::lightning::routing::gossip::P2PGossipSync>),
	/// A (possibly foreign-language) implementation of [`BaseMessageHandler`]
	Foreign(BaseMessageHandlerAdapter),
}
impl lightning::ln::msgs::BaseMessageHandler for BaseMessageHandlerImpl {
	#[inline]
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		match self {
			BaseMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			BaseMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			BaseMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner.read().unwrap()),
			BaseMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner.read().unwrap()),
			BaseMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			BaseMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			BaseMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(this_impl),
		}
	}
	#[inline]
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		match self {
			BaseMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner.read().unwrap(), their_node_id),
			BaseMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner.read().unwrap(), their_node_id),
			BaseMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(this_impl, their_node_id),
		}
	}
	#[inline]
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		match self {
			BaseMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			BaseMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			BaseMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner.read().unwrap()),
			BaseMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner.read().unwrap()),
			BaseMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			BaseMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			BaseMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(this_impl),
		}
	}
	#[inline]
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		match self {
			BaseMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner.read().unwrap(), their_node_id),
			BaseMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner.read().unwrap(), their_node_id),
			BaseMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			BaseMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(this_impl, their_node_id),
		}
	}
	#[inline]
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		match self {
			BaseMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			BaseMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			BaseMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner.read().unwrap(), their_node_id, msg, inbound),
			BaseMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner.read().unwrap(), their_node_id, msg, inbound),
			BaseMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			BaseMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			BaseMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(this_impl, their_node_id, msg, inbound),
		}
	}
}

/// Some implementation of BaseMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`ChainMonitor`], [`ChannelManager`], [`ErroringMessageHandler`], [`IgnoringMessageHandler`], [`OnionMessenger`], [`P2PGossipSync`]) return this from
/// their `as_base_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`BaseMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyBaseMessageHandler` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the `AnyBaseMessageHandler`
/// itself right after passing it on. An implementation must not store an `AnyBaseMessageHandler` of
/// itself, nor anything else which holds it - directly or through other objects: neither would ever
/// be freed. Make the `AnyBaseMessageHandler` where it is passed instead. An implementation which
/// needs an object it was given to holds a weak reference (of its language) to the very object the
/// application keeps, or releases its reference at shutdown. See "Object lifetimes and reference
/// cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyBaseMessageHandler {
	/// The implementation held
	pub(crate) inner: BaseMessageHandlerImpl,
}
impl core::ops::Deref for AnyBaseMessageHandler {
	type Target = BaseMessageHandlerImpl;
	fn deref(&self) -> &BaseMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnyBaseMessageHandler {
	/// Wraps an implementation of the [`BaseMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyBaseMessageHandler` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn BaseMessageHandler>) -> Self {
		Self { inner: BaseMessageHandlerImpl::Foreign(BaseMessageHandlerAdapter { inner: implementation }) }
	}
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	pub fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	/// Indicates a connection to the peer failed/an existing connection was lost.
	pub fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&self.inner, their_node_id);
		ret
	}
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	pub fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	pub fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	pub fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// A trait to describe an object which can receive channel messages.
///
/// Messages MAY be called in parallel when they originate from different `their_node_ids`, however
/// they MUST NOT be called in parallel when the two calls have the same `their_node_id`.
///
/// (This is the interface implementations of ChannelMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyChannelMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyChannelMessageHandler`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait ChannelMessageHandler: Send + Sync {
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent>;
	/// Indicates a connection to the peer failed/an existing connection was lost.
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey);
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures>;
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures>;
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError>;
	/// Handle an incoming `open_channel` message from the given peer.
	fn handle_open_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::OpenChannel>);
	/// Handle an incoming `open_channel2` message from the given peer.
	fn handle_open_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::OpenChannelV2>);
	/// Handle an incoming `accept_channel` message from the given peer.
	fn handle_accept_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::AcceptChannel>);
	/// Handle an incoming `accept_channel2` message from the given peer.
	fn handle_accept_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::AcceptChannelV2>);
	/// Handle an incoming `funding_created` message from the given peer.
	fn handle_funding_created(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::FundingCreated>);
	/// Handle an incoming `funding_signed` message from the given peer.
	fn handle_funding_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::FundingSigned>);
	/// Handle an incoming `channel_ready` message from the given peer.
	fn handle_channel_ready(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelReady>);
	/// Handle an incoming `peer_storage` message from the given peer.
	fn handle_peer_storage(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::PeerStorage>);
	/// Handle an incoming `peer_storage_retrieval` message from the given peer.
	fn handle_peer_storage_retrieval(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::PeerStorageRetrieval>);
	/// Handle an incoming `shutdown` message from the given peer.
	fn handle_shutdown(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Shutdown>);
	/// Handle an incoming `closing_signed` message from the given peer.
	fn handle_closing_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ClosingSigned>);
	/// Handle an incoming `stfu` message from the given peer.
	fn handle_stfu(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Stfu>);
	/// Handle an incoming `splice_init` message from the given peer.
	fn handle_splice_init(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceInit>);
	/// Handle an incoming `splice_ack` message from the given peer.
	fn handle_splice_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceAck>);
	/// Handle an incoming `splice_locked` message from the given peer.
	fn handle_splice_locked(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceLocked>);
	/// Handle an incoming `tx_add_input message` from the given peer.
	fn handle_tx_add_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAddInput>);
	/// Handle an incoming `tx_add_output` message from the given peer.
	fn handle_tx_add_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAddOutput>);
	/// Handle an incoming `tx_remove_input` message from the given peer.
	fn handle_tx_remove_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxRemoveInput>);
	/// Handle an incoming `tx_remove_output` message from the given peer.
	fn handle_tx_remove_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxRemoveOutput>);
	/// Handle an incoming `tx_complete message` from the given peer.
	fn handle_tx_complete(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxComplete>);
	/// Handle an incoming `tx_signatures` message from the given peer.
	fn handle_tx_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxSignatures>);
	/// Handle an incoming `tx_init_rbf` message from the given peer.
	fn handle_tx_init_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxInitRbf>);
	/// Handle an incoming `tx_ack_rbf` message from the given peer.
	fn handle_tx_ack_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAckRbf>);
	/// Handle an incoming `tx_abort message` from the given peer.
	fn handle_tx_abort(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAbort>);
	/// Handle an incoming `update_add_htlc` message from the given peer.
	fn handle_update_add_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateAddHTLC>);
	/// Handle an incoming `update_fulfill_htlc` message from the given peer.
	fn handle_update_fulfill_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFulfillHTLC>);
	/// Handle an incoming `update_fail_htlc` message from the given peer.
	fn handle_update_fail_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFailHTLC>);
	/// Handle an incoming `update_fail_malformed_htlc` message from the given peer.
	fn handle_update_fail_malformed_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFailMalformedHTLC>);
	/// Handle an incoming `commitment_signed` message from the given peer.
	fn handle_commitment_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::CommitmentSigned>);
	/// Handle a batch of incoming `commitment_signed` message from the given peer.
	fn handle_commitment_signed_batch(&self, their_node_id: bitcoin::secp256k1::PublicKey, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, batch: Vec<std::sync::Arc<crate::lightning::ln::msgs::CommitmentSigned>>);
	/// Handle an incoming `revoke_and_ack` message from the given peer.
	fn handle_revoke_and_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::RevokeAndACK>);
	/// Handle an incoming `update_fee` message from the given peer.
	fn handle_update_fee(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFee>);
	/// Handle an incoming `announcement_signatures` message from the given peer.
	fn handle_announcement_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::AnnouncementSignatures>);
	/// Handle an incoming `channel_reestablish` message from the given peer.
	fn handle_channel_reestablish(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelReestablish>);
	/// Handle an incoming `channel_update` message from the given peer.
	fn handle_channel_update(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>);
	/// Handle an incoming `error` message from the given peer.
	fn handle_error(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ErrorMessage>);
	/// Gets the chain hashes for this `ChannelMessageHandler` indicating which chains it supports.
	///
	/// If it's `None`, then no particular network chain hash compatibility will be enforced when
	/// connecting to peers.
	fn get_chain_hashes(&self) -> Option<Vec<bitcoin::constants::ChainHash>>;
	/// Indicates that a message was received from any peer for any handler.
	/// Called before the message is passed to the appropriate handler.
	/// Useful for indicating that a network connection is active.
	///
	/// Note: Since this function is called frequently, it should be as
	/// efficient as possible for its intended purpose.
	fn message_received(&self);
}

/// A holder for a (possibly foreign-language) implementation of ChannelMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct ChannelMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn ChannelMessageHandler>,
}
impl lightning::ln::msgs::BaseMessageHandler for ChannelMessageHandlerAdapter {
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		let mut ret = self.inner.get_and_clear_pending_msg_events();
		ret.into_iter().map(|inner_arg| inner_arg.into_native()).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = self.inner.peer_disconnected(their_node_id);
		ret
	}
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		let mut ret = self.inner.provided_node_features();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		let mut ret = self.inner.provided_init_features(their_node_id);
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		let mut ret = self.inner.peer_connected(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::Init { inner: std::sync::RwLock::new(Clone::clone(msg)) }), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}
impl lightning::ln::msgs::ChannelMessageHandler for ChannelMessageHandlerAdapter {
	fn handle_open_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::OpenChannel) {
		let mut ret = self.inner.handle_open_channel(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::OpenChannel { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_open_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::OpenChannelV2) {
		let mut ret = self.inner.handle_open_channel_v2(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::OpenChannelV2 { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_accept_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::AcceptChannel) {
		let mut ret = self.inner.handle_accept_channel(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::AcceptChannel { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_accept_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::AcceptChannelV2) {
		let mut ret = self.inner.handle_accept_channel_v2(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::AcceptChannelV2 { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_funding_created(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::FundingCreated) {
		let mut ret = self.inner.handle_funding_created(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::FundingCreated { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_funding_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::FundingSigned) {
		let mut ret = self.inner.handle_funding_signed(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::FundingSigned { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_channel_ready(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ChannelReady) {
		let mut ret = self.inner.handle_channel_ready(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::ChannelReady { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_peer_storage(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::PeerStorage) {
		let mut ret = self.inner.handle_peer_storage(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::PeerStorage { inner: std::sync::RwLock::new(msg) }));
		ret
	}
	fn handle_peer_storage_retrieval(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::PeerStorageRetrieval) {
		let mut ret = self.inner.handle_peer_storage_retrieval(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::PeerStorageRetrieval { inner: std::sync::RwLock::new(msg) }));
		ret
	}
	fn handle_shutdown(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Shutdown) {
		let mut ret = self.inner.handle_shutdown(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::Shutdown { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_closing_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ClosingSigned) {
		let mut ret = self.inner.handle_closing_signed(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::ClosingSigned { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_stfu(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Stfu) {
		let mut ret = self.inner.handle_stfu(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::Stfu { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_splice_init(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::SpliceInit) {
		let mut ret = self.inner.handle_splice_init(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::SpliceInit { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_splice_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::SpliceAck) {
		let mut ret = self.inner.handle_splice_ack(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::SpliceAck { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_splice_locked(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::SpliceLocked) {
		let mut ret = self.inner.handle_splice_locked(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::SpliceLocked { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_add_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAddInput) {
		let mut ret = self.inner.handle_tx_add_input(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxAddInput { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_add_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAddOutput) {
		let mut ret = self.inner.handle_tx_add_output(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxAddOutput { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_remove_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxRemoveInput) {
		let mut ret = self.inner.handle_tx_remove_input(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxRemoveInput { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_remove_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxRemoveOutput) {
		let mut ret = self.inner.handle_tx_remove_output(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxRemoveOutput { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_complete(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxComplete) {
		let mut ret = self.inner.handle_tx_complete(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxComplete { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxSignatures) {
		let mut ret = self.inner.handle_tx_signatures(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxSignatures { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_init_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxInitRbf) {
		let mut ret = self.inner.handle_tx_init_rbf(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxInitRbf { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_ack_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAckRbf) {
		let mut ret = self.inner.handle_tx_ack_rbf(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxAckRbf { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_tx_abort(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAbort) {
		let mut ret = self.inner.handle_tx_abort(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::TxAbort { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_update_add_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateAddHTLC) {
		let mut ret = self.inner.handle_update_add_htlc(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::UpdateAddHTLC { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_update_fulfill_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::UpdateFulfillHTLC) {
		let mut ret = self.inner.handle_update_fulfill_htlc(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFulfillHTLC { inner: std::sync::RwLock::new(msg) }));
		ret
	}
	fn handle_update_fail_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateFailHTLC) {
		let mut ret = self.inner.handle_update_fail_htlc(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFailHTLC { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_update_fail_malformed_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateFailMalformedHTLC) {
		let mut ret = self.inner.handle_update_fail_malformed_htlc(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFailMalformedHTLC { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_commitment_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::CommitmentSigned) {
		let mut ret = self.inner.handle_commitment_signed(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::CommitmentSigned { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_commitment_signed_batch(&self, their_node_id: bitcoin::secp256k1::PublicKey, channel_id: lightning::ln::types::ChannelId, batch: Vec<lightning::ln::msgs::CommitmentSigned>) {
		let mut ret = self.inner.handle_commitment_signed_batch(their_node_id, std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(channel_id) }), batch.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::CommitmentSigned { inner: std::sync::RwLock::new(inner_ret) })).collect());
		ret
	}
	fn handle_revoke_and_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::RevokeAndACK) {
		let mut ret = self.inner.handle_revoke_and_ack(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::RevokeAndACK { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_update_fee(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateFee) {
		let mut ret = self.inner.handle_update_fee(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::UpdateFee { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_announcement_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::AnnouncementSignatures) {
		let mut ret = self.inner.handle_announcement_signatures(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::AnnouncementSignatures { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_channel_reestablish(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ChannelReestablish) {
		let mut ret = self.inner.handle_channel_reestablish(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::ChannelReestablish { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_channel_update(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ChannelUpdate) {
		let mut ret = self.inner.handle_channel_update(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn handle_error(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ErrorMessage) {
		let mut ret = self.inner.handle_error(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::ErrorMessage { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn get_chain_hashes(&self) -> Option<Vec<bitcoin::constants::ChainHash>> {
		let mut ret = self.inner.get_chain_hashes();
		ret.map(|inner_arg| inner_arg.into_iter().map(|inner_arg| inner_arg).collect())
	}
	fn message_received(&self) {
		let mut ret = self.inner.message_received();
		ret
	}
}

/// The implementation of ChannelMessageHandler an [`AnyChannelMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`ChannelMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a ChannelMessageHandler is instantiated with (through the [`AnyChannelMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum ChannelMessageHandlerImpl {
	/// A [`crate::lightning::ln::channelmanager::ChannelManager`]
	ChannelManager(std::sync::Arc<crate::lightning::ln::channelmanager::ChannelManager>),
	/// A [`crate::lightning::ln::peer_handler::ErroringMessageHandler`]
	ErroringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::ErroringMessageHandler>),
	/// A (possibly foreign-language) implementation of [`ChannelMessageHandler`]
	Foreign(ChannelMessageHandlerAdapter),
}
impl lightning::ln::msgs::BaseMessageHandler for ChannelMessageHandlerImpl {
	#[inline]
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner.read().unwrap()),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(this_impl),
		}
	}
	#[inline]
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner.read().unwrap(), their_node_id),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(this_impl, their_node_id),
		}
	}
	#[inline]
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner.read().unwrap()),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(this_impl),
		}
	}
	#[inline]
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner.read().unwrap(), their_node_id),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(this_impl, their_node_id),
		}
	}
	#[inline]
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner.read().unwrap(), their_node_id, msg, inbound),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(this_impl, their_node_id, msg, inbound),
		}
	}
}
impl lightning::ln::msgs::ChannelMessageHandler for ChannelMessageHandlerImpl {
	#[inline]
	fn handle_open_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::OpenChannel) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_open_channel(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_open_channel(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_open_channel(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_open_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::OpenChannelV2) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_open_channel_v2(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_open_channel_v2(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_open_channel_v2(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_accept_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::AcceptChannel) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_accept_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::AcceptChannelV2) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel_v2(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel_v2(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel_v2(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_funding_created(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::FundingCreated) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_funding_created(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_funding_created(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_funding_created(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_funding_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::FundingSigned) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_funding_signed(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_funding_signed(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_funding_signed(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_channel_ready(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ChannelReady) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_ready(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_ready(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_ready(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_peer_storage(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::PeerStorage) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_peer_storage_retrieval(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::PeerStorageRetrieval) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage_retrieval(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage_retrieval(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage_retrieval(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_shutdown(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Shutdown) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_shutdown(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_shutdown(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_shutdown(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_closing_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ClosingSigned) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_closing_signed(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_closing_signed(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_closing_signed(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_stfu(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Stfu) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_stfu(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_stfu(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_stfu(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_splice_init(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::SpliceInit) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_init(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_init(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_init(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_splice_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::SpliceAck) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_ack(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_ack(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_ack(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_splice_locked(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::SpliceLocked) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_locked(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_locked(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_splice_locked(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_add_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAddInput) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_input(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_input(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_input(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_add_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAddOutput) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_output(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_output(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_output(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_remove_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxRemoveInput) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_input(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_input(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_input(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_remove_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxRemoveOutput) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_output(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_output(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_output(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_complete(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxComplete) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_complete(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_complete(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_complete(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxSignatures) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_signatures(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_signatures(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_signatures(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_init_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxInitRbf) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_init_rbf(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_init_rbf(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_init_rbf(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_ack_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAckRbf) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_ack_rbf(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_ack_rbf(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_ack_rbf(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_tx_abort(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::TxAbort) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_abort(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_abort(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_tx_abort(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_update_add_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateAddHTLC) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_add_htlc(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_add_htlc(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_add_htlc(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_update_fulfill_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::UpdateFulfillHTLC) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fulfill_htlc(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fulfill_htlc(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fulfill_htlc(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_update_fail_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateFailHTLC) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_htlc(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_htlc(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_htlc(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_update_fail_malformed_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateFailMalformedHTLC) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_malformed_htlc(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_malformed_htlc(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_malformed_htlc(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_commitment_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::CommitmentSigned) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_commitment_signed_batch(&self, their_node_id: bitcoin::secp256k1::PublicKey, channel_id: lightning::ln::types::ChannelId, batch: Vec<lightning::ln::msgs::CommitmentSigned>) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed_batch(&*this_impl.inner, their_node_id, channel_id, batch),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed_batch(&*this_impl.inner.read().unwrap(), their_node_id, channel_id, batch),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed_batch(this_impl, their_node_id, channel_id, batch),
		}
	}
	#[inline]
	fn handle_revoke_and_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::RevokeAndACK) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_revoke_and_ack(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_revoke_and_ack(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_revoke_and_ack(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_update_fee(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::UpdateFee) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fee(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fee(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_update_fee(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_announcement_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::AnnouncementSignatures) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_announcement_signatures(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_announcement_signatures(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_announcement_signatures(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_channel_reestablish(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ChannelReestablish) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_reestablish(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_reestablish(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_reestablish(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_channel_update(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ChannelUpdate) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_update(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_update(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_channel_update(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_error(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::ErrorMessage) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_error(&*this_impl.inner, their_node_id, msg),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_error(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::handle_error(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn get_chain_hashes(&self) -> Option<Vec<bitcoin::constants::ChainHash>> {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::get_chain_hashes(&*this_impl.inner),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::get_chain_hashes(&*this_impl.inner.read().unwrap()),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::get_chain_hashes(this_impl),
		}
	}
	#[inline]
	fn message_received(&self) {
		match self {
			ChannelMessageHandlerImpl::ChannelManager(this_impl) => lightning::ln::msgs::ChannelMessageHandler::message_received(&*this_impl.inner),
			ChannelMessageHandlerImpl::ErroringMessageHandler(this_impl) => lightning::ln::msgs::ChannelMessageHandler::message_received(&*this_impl.inner.read().unwrap()),
			ChannelMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::ChannelMessageHandler::message_received(this_impl),
		}
	}
}

/// Some implementation of ChannelMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`ChannelManager`], [`ErroringMessageHandler`]) return this from
/// their `as_channel_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`ChannelMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyChannelMessageHandler` keeps the implementation it holds alive, and so does whatever it
/// is passed to, for as long as that holds it: the application may release the
/// `AnyChannelMessageHandler` itself right after passing it on. An implementation must not store an
/// `AnyChannelMessageHandler` of itself, nor anything else which holds it - directly or through
/// other objects: neither would ever be freed. Make the `AnyChannelMessageHandler` where it is
/// passed instead. An implementation which needs an object it was given to holds a weak reference
/// (of its language) to the very object the application keeps, or releases its reference at
/// shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyChannelMessageHandler {
	/// The implementation held
	pub(crate) inner: ChannelMessageHandlerImpl,
}
impl core::ops::Deref for AnyChannelMessageHandler {
	type Target = ChannelMessageHandlerImpl;
	fn deref(&self) -> &ChannelMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnyChannelMessageHandler {
	/// Wraps an implementation of the [`ChannelMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyChannelMessageHandler` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn ChannelMessageHandler>) -> Self {
		Self { inner: ChannelMessageHandlerImpl::Foreign(ChannelMessageHandlerAdapter { inner: implementation }) }
	}
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	pub fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	/// Indicates a connection to the peer failed/an existing connection was lost.
	pub fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&self.inner, their_node_id);
		ret
	}
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	pub fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	pub fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	pub fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Handle an incoming `open_channel` message from the given peer.
	pub fn handle_open_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::OpenChannel>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_open_channel(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `open_channel2` message from the given peer.
	pub fn handle_open_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::OpenChannelV2>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_open_channel_v2(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `accept_channel` message from the given peer.
	pub fn handle_accept_channel(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::AcceptChannel>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `accept_channel2` message from the given peer.
	pub fn handle_accept_channel_v2(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::AcceptChannelV2>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_accept_channel_v2(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `funding_created` message from the given peer.
	pub fn handle_funding_created(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::FundingCreated>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_funding_created(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `funding_signed` message from the given peer.
	pub fn handle_funding_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::FundingSigned>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_funding_signed(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `channel_ready` message from the given peer.
	pub fn handle_channel_ready(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelReady>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_channel_ready(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `peer_storage` message from the given peer.
	pub fn handle_peer_storage(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::PeerStorage>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage(&self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Handle an incoming `peer_storage_retrieval` message from the given peer.
	pub fn handle_peer_storage_retrieval(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::PeerStorageRetrieval>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_peer_storage_retrieval(&self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Handle an incoming `shutdown` message from the given peer.
	pub fn handle_shutdown(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Shutdown>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_shutdown(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `closing_signed` message from the given peer.
	pub fn handle_closing_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ClosingSigned>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_closing_signed(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `stfu` message from the given peer.
	pub fn handle_stfu(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Stfu>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_stfu(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `splice_init` message from the given peer.
	pub fn handle_splice_init(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceInit>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_splice_init(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `splice_ack` message from the given peer.
	pub fn handle_splice_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceAck>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_splice_ack(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `splice_locked` message from the given peer.
	pub fn handle_splice_locked(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::SpliceLocked>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_splice_locked(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_add_input message` from the given peer.
	pub fn handle_tx_add_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAddInput>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_input(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_add_output` message from the given peer.
	pub fn handle_tx_add_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAddOutput>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_add_output(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_remove_input` message from the given peer.
	pub fn handle_tx_remove_input(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxRemoveInput>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_input(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_remove_output` message from the given peer.
	pub fn handle_tx_remove_output(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxRemoveOutput>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_remove_output(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_complete message` from the given peer.
	pub fn handle_tx_complete(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxComplete>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_complete(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_signatures` message from the given peer.
	pub fn handle_tx_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxSignatures>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_signatures(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_init_rbf` message from the given peer.
	pub fn handle_tx_init_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxInitRbf>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_init_rbf(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_ack_rbf` message from the given peer.
	pub fn handle_tx_ack_rbf(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAckRbf>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_ack_rbf(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `tx_abort message` from the given peer.
	pub fn handle_tx_abort(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::TxAbort>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_tx_abort(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `update_add_htlc` message from the given peer.
	pub fn handle_update_add_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateAddHTLC>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_update_add_htlc(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `update_fulfill_htlc` message from the given peer.
	pub fn handle_update_fulfill_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFulfillHTLC>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_update_fulfill_htlc(&self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Handle an incoming `update_fail_htlc` message from the given peer.
	pub fn handle_update_fail_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFailHTLC>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_htlc(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `update_fail_malformed_htlc` message from the given peer.
	pub fn handle_update_fail_malformed_htlc(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFailMalformedHTLC>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_update_fail_malformed_htlc(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `commitment_signed` message from the given peer.
	pub fn handle_commitment_signed(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::CommitmentSigned>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle a batch of incoming `commitment_signed` message from the given peer.
	pub fn handle_commitment_signed_batch(&self, their_node_id: bitcoin::secp256k1::PublicKey, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, batch: Vec<std::sync::Arc<crate::lightning::ln::msgs::CommitmentSigned>>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_commitment_signed_batch(&self.inner, their_node_id, { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, batch.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		ret
	}
	/// Handle an incoming `revoke_and_ack` message from the given peer.
	pub fn handle_revoke_and_ack(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::RevokeAndACK>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_revoke_and_ack(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `update_fee` message from the given peer.
	pub fn handle_update_fee(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::UpdateFee>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_update_fee(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `announcement_signatures` message from the given peer.
	pub fn handle_announcement_signatures(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::AnnouncementSignatures>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_announcement_signatures(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `channel_reestablish` message from the given peer.
	pub fn handle_channel_reestablish(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelReestablish>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_channel_reestablish(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `channel_update` message from the given peer.
	pub fn handle_channel_update(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_channel_update(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Handle an incoming `error` message from the given peer.
	pub fn handle_error(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ErrorMessage>) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::handle_error(&self.inner, their_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Gets the chain hashes for this `ChannelMessageHandler` indicating which chains it supports.
	///
	/// If it's `None`, then no particular network chain hash compatibility will be enforced when
	/// connecting to peers.
	pub fn get_chain_hashes(&self) -> Option<Vec<bitcoin::constants::ChainHash>> {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::get_chain_hashes(&self.inner);
		ret.map(|inner_ret| inner_ret.into_iter().map(|inner_ret| inner_ret).collect())
	}
	/// Indicates that a message was received from any peer for any handler.
	/// Called before the message is passed to the appropriate handler.
	/// Useful for indicating that a network connection is active.
	///
	/// Note: Since this function is called frequently, it should be as
	/// efficient as possible for its intended purpose.
	pub fn message_received(&self) {
		let mut ret = lightning::ln::msgs::ChannelMessageHandler::message_received(&self.inner);
		ret
	}
}

/// A trait to describe an object which can receive routing messages.
///
/// # Implementor DoS Warnings
///
/// For messages enabled with the `gossip_queries` feature there are potential DoS vectors when
/// handling inbound queries. Implementors using an on-disk network graph should be aware of
/// repeated disk I/O for queries accessing different parts of the network graph.
///
/// (This is the interface implementations of RoutingMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyRoutingMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyRoutingMessageHandler`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait RoutingMessageHandler: Send + Sync {
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent>;
	/// Indicates a connection to the peer failed/an existing connection was lost.
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey);
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures>;
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures>;
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError>;
	/// Handle an incoming `node_announcement` message, returning `true` if it should be forwarded on,
	/// `false` or returning an `Err` otherwise.
	///
	/// If `their_node_id` is `None`, the message was generated by our own local node.
	fn handle_node_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>) -> Result<bool, crate::lightning::ln::msgs::LightningError>;
	/// Handle a `channel_announcement` message, returning `true` if it should be forwarded on, `false`
	/// or returning an `Err` otherwise.
	///
	/// If `their_node_id` is `None`, the message was generated by our own local node.
	fn handle_channel_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>) -> Result<bool, crate::lightning::ln::msgs::LightningError>;
	/// Handle an incoming `channel_update` message, returning the node IDs of the channel
	/// participants if the message should be forwarded on, `None` or returning an `Err` otherwise.
	///
	/// If `their_node_id` is `None`, the message was generated by our own local node.
	fn handle_channel_update(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>) -> Result<Option<crate::tuples::TupleNodeIdNodeId>, crate::lightning::ln::msgs::LightningError>;
	/// Gets channel announcements and updates required to dump our routing table to a remote node,
	/// starting at the `short_channel_id` indicated by `starting_point` and including announcements
	/// for a single channel.
	fn get_next_channel_announcement(&self, starting_point: u64) -> Option<crate::tuples::TupleChannelAnnouncementOptionChannelUpdateOptionChannelUpdate>;
	/// Gets a node announcement required to dump our routing table to a remote node, starting at
	/// the node *after* the provided pubkey and including up to one announcement immediately
	/// higher (as defined by `<PublicKey as Ord>::cmp`) than `starting_point`.
	/// If `None` is provided for `starting_point`, we start at the first node.
	fn get_next_node_announcement(&self, starting_point: Option<std::sync::Arc<crate::lightning::routing::gossip::NodeId>>) -> Option<std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>>;
	/// Handles the reply of a query we initiated to learn about channels
	/// for a given range of blocks. We can expect to receive one or more
	/// replies to a single query.
	fn handle_reply_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ReplyChannelRange>) -> Result<(), crate::lightning::ln::msgs::LightningError>;
	/// Handles the reply of a query we initiated asking for routing gossip
	/// messages for a list of channels. We should receive this message when
	/// a node has completed its best effort to send us the pertaining routing
	/// gossip messages.
	fn handle_reply_short_channel_ids_end(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ReplyShortChannelIdsEnd>) -> Result<(), crate::lightning::ln::msgs::LightningError>;
	/// Handles when a peer asks us to send a list of `short_channel_id`s
	/// for the requested range of blocks.
	fn handle_query_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::QueryChannelRange>) -> Result<(), crate::lightning::ln::msgs::LightningError>;
	/// Handles when a peer asks us to send routing gossip messages for a
	/// list of `short_channel_id`s.
	fn handle_query_short_channel_ids(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::QueryShortChannelIds>) -> Result<(), crate::lightning::ln::msgs::LightningError>;
	/// Indicates that there are a large number of [`ChannelAnnouncement`] (or other) messages
	/// pending some async action. While there is no guarantee of the rate of future messages, the
	/// caller should seek to reduce the rate of new gossip messages handled, especially
	/// [`ChannelAnnouncement`]s.
	fn processing_queue_high(&self) -> bool;
}

/// A holder for a (possibly foreign-language) implementation of RoutingMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct RoutingMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn RoutingMessageHandler>,
}
impl lightning::ln::msgs::BaseMessageHandler for RoutingMessageHandlerAdapter {
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		let mut ret = self.inner.get_and_clear_pending_msg_events();
		ret.into_iter().map(|inner_arg| inner_arg.into_native()).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = self.inner.peer_disconnected(their_node_id);
		ret
	}
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		let mut ret = self.inner.provided_node_features();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		let mut ret = self.inner.provided_init_features(their_node_id);
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		let mut ret = self.inner.peer_connected(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::Init { inner: std::sync::RwLock::new(Clone::clone(msg)) }), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}
impl lightning::ln::msgs::RoutingMessageHandler for RoutingMessageHandlerAdapter {
	fn handle_node_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: &lightning::ln::msgs::NodeAnnouncement) -> Result<bool, lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.handle_node_announcement(their_node_id.map(|inner_ret| inner_ret), std::sync::Arc::new(crate::lightning::ln::msgs::NodeAnnouncement { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(e.into_native()),
		}
	}
	fn handle_channel_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: &lightning::ln::msgs::ChannelAnnouncement) -> Result<bool, lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.handle_channel_announcement(their_node_id.map(|inner_ret| inner_ret), std::sync::Arc::new(crate::lightning::ln::msgs::ChannelAnnouncement { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(e.into_native()),
		}
	}
	fn handle_channel_update(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: &lightning::ln::msgs::ChannelUpdate) -> Result<Option<(lightning::routing::gossip::NodeId, lightning::routing::gossip::NodeId)>, lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.handle_channel_update(their_node_id.map(|inner_ret| inner_ret), std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		match ret {
			Ok(res) => Ok(res.map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) })),
			Err(e) => Err(e.into_native()),
		}
	}
	fn get_next_channel_announcement(&self, starting_point: u64) -> Option<(lightning::ln::msgs::ChannelAnnouncement, Option<lightning::ln::msgs::ChannelUpdate>, Option<lightning::ln::msgs::ChannelUpdate>)> {
		let mut ret = self.inner.get_next_channel_announcement(starting_point);
		ret.map(|inner_arg| { let tuple_conv_val = inner_arg; ({ let inner_lock = tuple_conv_val.a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, tuple_conv_val.b.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }), tuple_conv_val.c.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) })) })
	}
	fn get_next_node_announcement(&self, starting_point: Option<&lightning::routing::gossip::NodeId>) -> Option<lightning::ln::msgs::NodeAnnouncement> {
		let mut ret = self.inner.get_next_node_announcement(starting_point.map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })));
		ret.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) })
	}
	fn handle_reply_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::ReplyChannelRange) -> Result<(), lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.handle_reply_channel_range(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::ReplyChannelRange { inner: std::sync::RwLock::new(msg) }));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(e.into_native()),
		}
	}
	fn handle_reply_short_channel_ids_end(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::ReplyShortChannelIdsEnd) -> Result<(), lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.handle_reply_short_channel_ids_end(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::ReplyShortChannelIdsEnd { inner: std::sync::RwLock::new(msg) }));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(e.into_native()),
		}
	}
	fn handle_query_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::QueryChannelRange) -> Result<(), lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.handle_query_channel_range(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::QueryChannelRange { inner: std::sync::RwLock::new(msg) }));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(e.into_native()),
		}
	}
	fn handle_query_short_channel_ids(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::QueryShortChannelIds) -> Result<(), lightning::ln::msgs::LightningError> {
		let mut ret = self.inner.handle_query_short_channel_ids(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::QueryShortChannelIds { inner: std::sync::RwLock::new(msg) }));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(e.into_native()),
		}
	}
	fn processing_queue_high(&self) -> bool {
		let mut ret = self.inner.processing_queue_high();
		ret
	}
}

/// The implementation of RoutingMessageHandler an [`AnyRoutingMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`RoutingMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a RoutingMessageHandler is instantiated with (through the [`AnyRoutingMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum RoutingMessageHandlerImpl {
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A [`crate::lightning::routing::gossip::P2PGossipSync`]
	P2PGossipSync(std::sync::Arc<crate::lightning::routing::gossip::P2PGossipSync>),
	/// A (possibly foreign-language) implementation of [`RoutingMessageHandler`]
	Foreign(RoutingMessageHandlerAdapter),
}
impl lightning::ln::msgs::BaseMessageHandler for RoutingMessageHandlerImpl {
	#[inline]
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner.read().unwrap()),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(this_impl),
		}
	}
	#[inline]
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner.read().unwrap(), their_node_id),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(this_impl, their_node_id),
		}
	}
	#[inline]
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner.read().unwrap()),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(this_impl),
		}
	}
	#[inline]
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner.read().unwrap(), their_node_id),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(this_impl, their_node_id),
		}
	}
	#[inline]
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner.read().unwrap(), their_node_id, msg, inbound),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(this_impl, their_node_id, msg, inbound),
		}
	}
}
impl lightning::ln::msgs::RoutingMessageHandler for RoutingMessageHandlerImpl {
	#[inline]
	fn handle_node_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: &lightning::ln::msgs::NodeAnnouncement) -> Result<bool, lightning::ln::msgs::LightningError> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_node_announcement(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_node_announcement(&*this_impl.inner, their_node_id, msg),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_node_announcement(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_channel_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: &lightning::ln::msgs::ChannelAnnouncement) -> Result<bool, lightning::ln::msgs::LightningError> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_channel_announcement(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_channel_announcement(&*this_impl.inner, their_node_id, msg),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_channel_announcement(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_channel_update(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: &lightning::ln::msgs::ChannelUpdate) -> Result<Option<(lightning::routing::gossip::NodeId, lightning::routing::gossip::NodeId)>, lightning::ln::msgs::LightningError> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_channel_update(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_channel_update(&*this_impl.inner, their_node_id, msg),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_channel_update(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn get_next_channel_announcement(&self, starting_point: u64) -> Option<(lightning::ln::msgs::ChannelAnnouncement, Option<lightning::ln::msgs::ChannelUpdate>, Option<lightning::ln::msgs::ChannelUpdate>)> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::get_next_channel_announcement(&*this_impl.inner.read().unwrap(), starting_point),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::get_next_channel_announcement(&*this_impl.inner, starting_point),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::get_next_channel_announcement(this_impl, starting_point),
		}
	}
	#[inline]
	fn get_next_node_announcement(&self, starting_point: Option<&lightning::routing::gossip::NodeId>) -> Option<lightning::ln::msgs::NodeAnnouncement> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::get_next_node_announcement(&*this_impl.inner.read().unwrap(), starting_point),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::get_next_node_announcement(&*this_impl.inner, starting_point),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::get_next_node_announcement(this_impl, starting_point),
		}
	}
	#[inline]
	fn handle_reply_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::ReplyChannelRange) -> Result<(), lightning::ln::msgs::LightningError> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_reply_channel_range(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_reply_channel_range(&*this_impl.inner, their_node_id, msg),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_reply_channel_range(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_reply_short_channel_ids_end(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::ReplyShortChannelIdsEnd) -> Result<(), lightning::ln::msgs::LightningError> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_reply_short_channel_ids_end(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_reply_short_channel_ids_end(&*this_impl.inner, their_node_id, msg),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_reply_short_channel_ids_end(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_query_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::QueryChannelRange) -> Result<(), lightning::ln::msgs::LightningError> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_query_channel_range(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_query_channel_range(&*this_impl.inner, their_node_id, msg),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_query_channel_range(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn handle_query_short_channel_ids(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: lightning::ln::msgs::QueryShortChannelIds) -> Result<(), lightning::ln::msgs::LightningError> {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_query_short_channel_ids(&*this_impl.inner.read().unwrap(), their_node_id, msg),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_query_short_channel_ids(&*this_impl.inner, their_node_id, msg),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::handle_query_short_channel_ids(this_impl, their_node_id, msg),
		}
	}
	#[inline]
	fn processing_queue_high(&self) -> bool {
		match self {
			RoutingMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::RoutingMessageHandler::processing_queue_high(&*this_impl.inner.read().unwrap()),
			RoutingMessageHandlerImpl::P2PGossipSync(this_impl) => lightning::ln::msgs::RoutingMessageHandler::processing_queue_high(&*this_impl.inner),
			RoutingMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::RoutingMessageHandler::processing_queue_high(this_impl),
		}
	}
}

/// Some implementation of RoutingMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`IgnoringMessageHandler`], [`P2PGossipSync`]) return this from
/// their `as_routing_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`RoutingMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyRoutingMessageHandler` keeps the implementation it holds alive, and so does whatever it
/// is passed to, for as long as that holds it: the application may release the
/// `AnyRoutingMessageHandler` itself right after passing it on. An implementation must not store an
/// `AnyRoutingMessageHandler` of itself, nor anything else which holds it - directly or through
/// other objects: neither would ever be freed. Make the `AnyRoutingMessageHandler` where it is
/// passed instead. An implementation which needs an object it was given to holds a weak reference
/// (of its language) to the very object the application keeps, or releases its reference at
/// shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyRoutingMessageHandler {
	/// The implementation held
	pub(crate) inner: RoutingMessageHandlerImpl,
}
impl core::ops::Deref for AnyRoutingMessageHandler {
	type Target = RoutingMessageHandlerImpl;
	fn deref(&self) -> &RoutingMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnyRoutingMessageHandler {
	/// Wraps an implementation of the [`RoutingMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyRoutingMessageHandler` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn RoutingMessageHandler>) -> Self {
		Self { inner: RoutingMessageHandlerImpl::Foreign(RoutingMessageHandlerAdapter { inner: implementation }) }
	}
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	pub fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	/// Indicates a connection to the peer failed/an existing connection was lost.
	pub fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&self.inner, their_node_id);
		ret
	}
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	pub fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	pub fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	pub fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Handle an incoming `node_announcement` message, returning `true` if it should be forwarded on,
	/// `false` or returning an `Err` otherwise.
	///
	/// If `their_node_id` is `None`, the message was generated by our own local node.
	pub fn handle_node_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>) -> Result<bool, crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_node_announcement(&self.inner, their_node_id.map(|inner_arg| inner_arg), &*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Handle a `channel_announcement` message, returning `true` if it should be forwarded on, `false`
	/// or returning an `Err` otherwise.
	///
	/// If `their_node_id` is `None`, the message was generated by our own local node.
	pub fn handle_channel_announcement(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelAnnouncement>) -> Result<bool, crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_channel_announcement(&self.inner, their_node_id.map(|inner_arg| inner_arg), &*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Handle an incoming `channel_update` message, returning the node IDs of the channel
	/// participants if the message should be forwarded on, `None` or returning an `Err` otherwise.
	///
	/// If `their_node_id` is `None`, the message was generated by our own local node.
	pub fn handle_channel_update(&self, their_node_id: Option<bitcoin::secp256k1::PublicKey>, msg: std::sync::Arc<crate::lightning::ln::msgs::ChannelUpdate>) -> Result<Option<crate::tuples::TupleNodeIdNodeId>, crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_channel_update(&self.inner, their_node_id.map(|inner_arg| inner_arg), &*msg.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleNodeIdNodeId { a: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(orig_b) }), } })),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Gets channel announcements and updates required to dump our routing table to a remote node,
	/// starting at the `short_channel_id` indicated by `starting_point` and including announcements
	/// for a single channel.
	pub fn get_next_channel_announcement(&self, starting_point: u64) -> Option<crate::tuples::TupleChannelAnnouncementOptionChannelUpdateOptionChannelUpdate> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::get_next_channel_announcement(&self.inner, starting_point);
		ret.map(|inner_ret| { let (orig_a, orig_b, orig_c) = inner_ret; crate::tuples::TupleChannelAnnouncementOptionChannelUpdateOptionChannelUpdate { a: std::sync::Arc::new(crate::lightning::ln::msgs::ChannelAnnouncement { inner: std::sync::RwLock::new(orig_a) }), b: orig_b.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(inner_ret) })), c: orig_c.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::ChannelUpdate { inner: std::sync::RwLock::new(inner_ret) })), } })
	}
	/// Gets a node announcement required to dump our routing table to a remote node, starting at
	/// the node *after* the provided pubkey and including up to one announcement immediately
	/// higher (as defined by `<PublicKey as Ord>::cmp`) than `starting_point`.
	/// If `None` is provided for `starting_point`, we start at the first node.
	pub fn get_next_node_announcement(&self, starting_point: Option<std::sync::Arc<crate::lightning::routing::gossip::NodeId>>) -> Option<std::sync::Arc<crate::lightning::ln::msgs::NodeAnnouncement>> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::get_next_node_announcement(&self.inner, starting_point.as_ref().map(|inner_arg| Clone::clone(&*inner_arg.inner.read().unwrap())).as_ref());
		ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::NodeAnnouncement { inner: std::sync::RwLock::new(inner_ret) }))
	}
	/// Handles the reply of a query we initiated to learn about channels
	/// for a given range of blocks. We can expect to receive one or more
	/// replies to a single query.
	pub fn handle_reply_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ReplyChannelRange>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_reply_channel_range(&self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Handles the reply of a query we initiated asking for routing gossip
	/// messages for a list of channels. We should receive this message when
	/// a node has completed its best effort to send us the pertaining routing
	/// gossip messages.
	pub fn handle_reply_short_channel_ids_end(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::ReplyShortChannelIdsEnd>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_reply_short_channel_ids_end(&self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Handles when a peer asks us to send a list of `short_channel_id`s
	/// for the requested range of blocks.
	pub fn handle_query_channel_range(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::QueryChannelRange>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_query_channel_range(&self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Handles when a peer asks us to send routing gossip messages for a
	/// list of `short_channel_id`s.
	pub fn handle_query_short_channel_ids(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::QueryShortChannelIds>) -> Result<(), crate::lightning::ln::msgs::LightningError> {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::handle_query_short_channel_ids(&self.inner, their_node_id, { let inner_lock = msg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::lightning::ln::msgs::LightningError::from_native(&e)),
		}
	}
	/// Indicates that there are a large number of [`ChannelAnnouncement`] (or other) messages
	/// pending some async action. While there is no guarantee of the rate of future messages, the
	/// caller should seek to reduce the rate of new gossip messages handled, especially
	/// [`ChannelAnnouncement`]s.
	pub fn processing_queue_high(&self) -> bool {
		let mut ret = lightning::ln::msgs::RoutingMessageHandler::processing_queue_high(&self.inner);
		ret
	}
}

/// A handler for received [`OnionMessage`]s and for providing generated ones to send.
///
/// (This is the interface implementations of OnionMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnyOnionMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyOnionMessageHandler`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait OnionMessageHandler: Send + Sync {
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent>;
	/// Indicates a connection to the peer failed/an existing connection was lost.
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey);
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures>;
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures>;
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError>;
	/// Handle an incoming `onion_message` message from the given peer.
	fn handle_onion_message(&self, peer_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>);
	/// Returns the next pending onion message for the peer with the given node id.
	///
	/// Note that onion messages can only be provided upstream via this method and *not* via
	/// [`BaseMessageHandler::get_and_clear_pending_msg_events`].
	fn next_onion_message_for_peer(&self, peer_node_id: bitcoin::secp256k1::PublicKey) -> Option<std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>>;
	/// Performs actions that should happen roughly every ten seconds after startup. Allows handlers
	/// to drop any buffered onion messages intended for prospective peerst.
	fn timer_tick_occurred(&self);
}

/// A holder for a (possibly foreign-language) implementation of OnionMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct OnionMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn OnionMessageHandler>,
}
impl lightning::ln::msgs::BaseMessageHandler for OnionMessageHandlerAdapter {
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		let mut ret = self.inner.get_and_clear_pending_msg_events();
		ret.into_iter().map(|inner_arg| inner_arg.into_native()).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = self.inner.peer_disconnected(their_node_id);
		ret
	}
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		let mut ret = self.inner.provided_node_features();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		let mut ret = self.inner.provided_init_features(their_node_id);
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		let mut ret = self.inner.peer_connected(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::Init { inner: std::sync::RwLock::new(Clone::clone(msg)) }), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}
impl lightning::ln::msgs::OnionMessageHandler for OnionMessageHandlerAdapter {
	fn handle_onion_message(&self, peer_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::OnionMessage) {
		let mut ret = self.inner.handle_onion_message(peer_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		ret
	}
	fn next_onion_message_for_peer(&self, peer_node_id: bitcoin::secp256k1::PublicKey) -> Option<lightning::ln::msgs::OnionMessage> {
		let mut ret = self.inner.next_onion_message_for_peer(peer_node_id);
		ret.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) })
	}
	fn timer_tick_occurred(&self) {
		let mut ret = self.inner.timer_tick_occurred();
		ret
	}
}

/// The implementation of OnionMessageHandler an [`AnyOnionMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`OnionMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a OnionMessageHandler is instantiated with (through the [`AnyOnionMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum OnionMessageHandlerImpl {
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A [`crate::lightning::onion_message::messenger::OnionMessenger`]
	OnionMessenger(std::sync::Arc<crate::lightning::onion_message::messenger::OnionMessenger>),
	/// A (possibly foreign-language) implementation of [`OnionMessageHandler`]
	Foreign(OnionMessageHandlerAdapter),
}
impl lightning::ln::msgs::BaseMessageHandler for OnionMessageHandlerImpl {
	#[inline]
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner.read().unwrap()),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(this_impl),
		}
	}
	#[inline]
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner.read().unwrap(), their_node_id),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(this_impl, their_node_id),
		}
	}
	#[inline]
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner.read().unwrap()),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(this_impl),
		}
	}
	#[inline]
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner.read().unwrap(), their_node_id),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(this_impl, their_node_id),
		}
	}
	#[inline]
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner.read().unwrap(), their_node_id, msg, inbound),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(this_impl, their_node_id, msg, inbound),
		}
	}
}
impl lightning::ln::msgs::OnionMessageHandler for OnionMessageHandlerImpl {
	#[inline]
	fn handle_onion_message(&self, peer_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::OnionMessage) {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::OnionMessageHandler::handle_onion_message(&*this_impl.inner.read().unwrap(), peer_node_id, msg),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::OnionMessageHandler::handle_onion_message(&*this_impl.inner, peer_node_id, msg),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::OnionMessageHandler::handle_onion_message(this_impl, peer_node_id, msg),
		}
	}
	#[inline]
	fn next_onion_message_for_peer(&self, peer_node_id: bitcoin::secp256k1::PublicKey) -> Option<lightning::ln::msgs::OnionMessage> {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::OnionMessageHandler::next_onion_message_for_peer(&*this_impl.inner.read().unwrap(), peer_node_id),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::OnionMessageHandler::next_onion_message_for_peer(&*this_impl.inner, peer_node_id),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::OnionMessageHandler::next_onion_message_for_peer(this_impl, peer_node_id),
		}
	}
	#[inline]
	fn timer_tick_occurred(&self) {
		match self {
			OnionMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::OnionMessageHandler::timer_tick_occurred(&*this_impl.inner.read().unwrap()),
			OnionMessageHandlerImpl::OnionMessenger(this_impl) => lightning::ln::msgs::OnionMessageHandler::timer_tick_occurred(&*this_impl.inner),
			OnionMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::OnionMessageHandler::timer_tick_occurred(this_impl),
		}
	}
}

/// Some implementation of OnionMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`IgnoringMessageHandler`], [`OnionMessenger`]) return this from
/// their `as_onion_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`OnionMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyOnionMessageHandler` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the
/// `AnyOnionMessageHandler` itself right after passing it on. An implementation must not store an
/// `AnyOnionMessageHandler` of itself, nor anything else which holds it - directly or through other
/// objects: neither would ever be freed. Make the `AnyOnionMessageHandler` where it is passed
/// instead. An implementation which needs an object it was given to holds a weak reference (of its
/// language) to the very object the application keeps, or releases its reference at shutdown. See
/// "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyOnionMessageHandler {
	/// The implementation held
	pub(crate) inner: OnionMessageHandlerImpl,
}
impl core::ops::Deref for AnyOnionMessageHandler {
	type Target = OnionMessageHandlerImpl;
	fn deref(&self) -> &OnionMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnyOnionMessageHandler {
	/// Wraps an implementation of the [`OnionMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyOnionMessageHandler` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn OnionMessageHandler>) -> Self {
		Self { inner: OnionMessageHandlerImpl::Foreign(OnionMessageHandlerAdapter { inner: implementation }) }
	}
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	pub fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	/// Indicates a connection to the peer failed/an existing connection was lost.
	pub fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&self.inner, their_node_id);
		ret
	}
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	pub fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	pub fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	pub fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Handle an incoming `onion_message` message from the given peer.
	pub fn handle_onion_message(&self, peer_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>) {
		let mut ret = lightning::ln::msgs::OnionMessageHandler::handle_onion_message(&self.inner, peer_node_id, &*msg.inner.read().unwrap());
		ret
	}
	/// Returns the next pending onion message for the peer with the given node id.
	///
	/// Note that onion messages can only be provided upstream via this method and *not* via
	/// [`BaseMessageHandler::get_and_clear_pending_msg_events`].
	pub fn next_onion_message_for_peer(&self, peer_node_id: bitcoin::secp256k1::PublicKey) -> Option<std::sync::Arc<crate::lightning::ln::msgs::OnionMessage>> {
		let mut ret = lightning::ln::msgs::OnionMessageHandler::next_onion_message_for_peer(&self.inner, peer_node_id);
		ret.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::msgs::OnionMessage { inner: std::sync::RwLock::new(inner_ret) }))
	}
	/// Performs actions that should happen roughly every ten seconds after startup. Allows handlers
	/// to drop any buffered onion messages intended for prospective peerst.
	pub fn timer_tick_occurred(&self) {
		let mut ret = lightning::ln::msgs::OnionMessageHandler::timer_tick_occurred(&self.inner);
		ret
	}
}

/// A handler which can only be used to send messages.
///
/// This is implemented by [`ChainMonitor`].
///
/// [`ChainMonitor`]: crate::chain::chainmonitor::ChainMonitor
///
/// (This is the interface implementations of SendOnlyMessageHandler written against these bindings implement. An
/// implementation is wrapped in an [`AnySendOnlyMessageHandler`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnySendOnlyMessageHandler`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait SendOnlyMessageHandler: Send + Sync {
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent>;
	/// Indicates a connection to the peer failed/an existing connection was lost.
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey);
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures>;
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures>;
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of SendOnlyMessageHandler, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct SendOnlyMessageHandlerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SendOnlyMessageHandler>,
}
impl lightning::ln::msgs::BaseMessageHandler for SendOnlyMessageHandlerAdapter {
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		let mut ret = self.inner.get_and_clear_pending_msg_events();
		ret.into_iter().map(|inner_arg| inner_arg.into_native()).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = self.inner.peer_disconnected(their_node_id);
		ret
	}
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		let mut ret = self.inner.provided_node_features();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		let mut ret = self.inner.provided_init_features(their_node_id);
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		let mut ret = self.inner.peer_connected(their_node_id, std::sync::Arc::new(crate::lightning::ln::msgs::Init { inner: std::sync::RwLock::new(Clone::clone(msg)) }), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}
impl lightning::ln::msgs::SendOnlyMessageHandler for SendOnlyMessageHandlerAdapter {
}

/// The implementation of SendOnlyMessageHandler an [`AnySendOnlyMessageHandler`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`SendOnlyMessageHandler`] trait, called through its adapter.
/// This is what native code generic over a SendOnlyMessageHandler is instantiated with (through the [`AnySendOnlyMessageHandler`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum SendOnlyMessageHandlerImpl {
	/// A [`crate::lightning::chain::chainmonitor::ChainMonitor`]
	ChainMonitor(std::sync::Arc<crate::lightning::chain::chainmonitor::ChainMonitor>),
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A (possibly foreign-language) implementation of [`SendOnlyMessageHandler`]
	Foreign(SendOnlyMessageHandlerAdapter),
}
impl lightning::ln::msgs::BaseMessageHandler for SendOnlyMessageHandlerImpl {
	#[inline]
	fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
		match self {
			SendOnlyMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner),
			SendOnlyMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*this_impl.inner.read().unwrap()),
			SendOnlyMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(this_impl),
		}
	}
	#[inline]
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		match self {
			SendOnlyMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner, their_node_id),
			SendOnlyMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*this_impl.inner.read().unwrap(), their_node_id),
			SendOnlyMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_disconnected(this_impl, their_node_id),
		}
	}
	#[inline]
	fn provided_node_features(&self) -> lightning_types::features::NodeFeatures {
		match self {
			SendOnlyMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner),
			SendOnlyMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*this_impl.inner.read().unwrap()),
			SendOnlyMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_node_features(this_impl),
		}
	}
	#[inline]
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> lightning_types::features::InitFeatures {
		match self {
			SendOnlyMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner, their_node_id),
			SendOnlyMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*this_impl.inner.read().unwrap(), their_node_id),
			SendOnlyMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::provided_init_features(this_impl, their_node_id),
		}
	}
	#[inline]
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
		match self {
			SendOnlyMessageHandlerImpl::ChainMonitor(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner, their_node_id, msg, inbound),
			SendOnlyMessageHandlerImpl::IgnoringMessageHandler(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(&*this_impl.inner.read().unwrap(), their_node_id, msg, inbound),
			SendOnlyMessageHandlerImpl::Foreign(this_impl) => lightning::ln::msgs::BaseMessageHandler::peer_connected(this_impl, their_node_id, msg, inbound),
		}
	}
}
impl lightning::ln::msgs::SendOnlyMessageHandler for SendOnlyMessageHandlerImpl {
}

/// Some implementation of SendOnlyMessageHandler: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`ChainMonitor`], [`IgnoringMessageHandler`]) return this from
/// their `as_send_only_message_handler` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`SendOnlyMessageHandler`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnySendOnlyMessageHandler` keeps the implementation it holds alive, and so does whatever it
/// is passed to, for as long as that holds it: the application may release the
/// `AnySendOnlyMessageHandler` itself right after passing it on. An implementation must not store
/// an `AnySendOnlyMessageHandler` of itself, nor anything else which holds it - directly or through
/// other objects: neither would ever be freed. Make the `AnySendOnlyMessageHandler` where it is
/// passed instead. An implementation which needs an object it was given to holds a weak reference
/// (of its language) to the very object the application keeps, or releases its reference at
/// shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnySendOnlyMessageHandler {
	/// The implementation held
	pub(crate) inner: SendOnlyMessageHandlerImpl,
}
impl core::ops::Deref for AnySendOnlyMessageHandler {
	type Target = SendOnlyMessageHandlerImpl;
	fn deref(&self) -> &SendOnlyMessageHandlerImpl { &self.inner }
}
#[uniffi::export]
impl AnySendOnlyMessageHandler {
	/// Wraps an implementation of the [`SendOnlyMessageHandler`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnySendOnlyMessageHandler` keeps `implementation` alive, and so does whatever it
	/// is passed to, for as long as that holds it. Do not store it in `implementation` itself, which
	/// would then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn SendOnlyMessageHandler>) -> Self {
		Self { inner: SendOnlyMessageHandlerImpl::Foreign(SendOnlyMessageHandlerAdapter { inner: implementation }) }
	}
	/// Gets the list of pending events which were generated by previous actions, clearing the list
	/// in the process.
	pub fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	/// Indicates a connection to the peer failed/an existing connection was lost.
	pub fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&self.inner, their_node_id);
		ret
	}
	/// Gets the node feature flags which this handler itself supports. All available handlers are
	/// queried similarly and their feature flags are OR'd together to form the [`NodeFeatures`]
	/// which are broadcasted in our [`NodeAnnouncement`] message.
	pub fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the init feature flags which should be sent to the given peer. All available handlers
	/// are queried similarly and their feature flags are OR'd together to form the [`InitFeatures`]
	/// which are sent in our [`Init`] message.
	///
	/// Note that this method is called before [`Self::peer_connected`].
	pub fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Handle a peer (re)connecting.
	///
	/// May return an `Err(())` to indicate that we should immediately disconnect from the peer
	/// (e.g. because the features they support are not sufficient to communicate with us).
	///
	/// Note, of course, that other message handlers may wish to communicate with the peer, which
	/// disconnecting them will prevent.
	///
	/// [`Self::peer_disconnected`] will not be called if `Err(())` is returned.
	pub fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::UnitError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// Information communicated in the onion to the recipient for multi-part tracking and proof that
/// the payment is associated with an invoice.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct FinalOnionHopData {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::FinalOnionHopData>,
}
impl core::fmt::Debug for FinalOnionHopData {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FinalOnionHopData {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl FinalOnionHopData {
	/// Constructs a new FinalOnionHopData given each field
	#[uniffi::constructor]
	pub fn new(payment_secret_arg: lightning_types::payment::PaymentSecret, total_msat_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::FinalOnionHopData {
			payment_secret: payment_secret_arg,
			total_msat: total_msat_arg,
		}) }
	}
	/// Serialize the FinalOnionHopData object into a byte array which can be read by FinalOnionHopData::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a FinalOnionHopData from a byte array, created by FinalOnionHopData::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::FinalOnionHopData as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// When sending a multi-part payment, this secret is used to identify a payment across HTLCs.
	/// Because it is generated by the recipient and included in the invoice, it also provides
	/// proof to the recipient that the payment was sent by someone with the generated invoice.
	pub fn get_payment_secret(&self) -> lightning_types::payment::PaymentSecret {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_secret;
		Clone::clone(inner_val)
	}
	/// When sending a multi-part payment, this secret is used to identify a payment across HTLCs.
	/// Because it is generated by the recipient and included in the invoice, it also provides
	/// proof to the recipient that the payment was sent by someone with the generated invoice.
	pub fn set_payment_secret(&self, val: lightning_types::payment::PaymentSecret) {
		self.inner.write().unwrap().payment_secret = val;
	}
	/// The intended total amount that this payment is for.
	///
	/// Message serialization may panic if this value is more than 21 million Bitcoin.
	pub fn get_total_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).total_msat;
		*inner_val
	}
	/// The intended total amount that this payment is for.
	///
	/// Message serialization may panic if this value is more than 21 million Bitcoin.
	pub fn set_total_msat(&self, val: u64) {
		self.inner.write().unwrap().total_msat = val;
	}
	/// Creates a copy of this FinalOnionHopData: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// BOLT 4 onion packet including hop data for the next peer.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct OnionPacket {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::OnionPacket>,
}
impl core::fmt::Debug for OnionPacket {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for OnionPacket {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for OnionPacket {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl OnionPacket {
	/// Constructs a new OnionPacket given each field
	#[uniffi::constructor]
	pub fn new(version_arg: u8, public_key_arg: crate::tuples::ResultPublicKeySecp256k1Error, hop_data_arg: crate::custom_types::Bytes1300, hmac_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::OnionPacket {
			version: version_arg,
			public_key: match public_key_arg { crate::tuples::ResultPublicKeySecp256k1Error::Ok { value } => Ok(value), crate::tuples::ResultPublicKeySecp256k1Error::Err { error } => Err(<bitcoin::secp256k1::Error>::from(error.into_native())) },
			hop_data: hop_data_arg.0,
			hmac: hmac_arg.0,
		}) }
	}
	/// Serialize the OnionPacket object into a byte array which can be read by OnionPacket::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a OnionPacket from a byte array, created by OnionPacket::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::OnionPacket as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// BOLT 4 version number.
	pub fn get_version(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).version;
		*inner_val
	}
	/// BOLT 4 version number.
	pub fn set_version(&self, val: u8) {
		self.inner.write().unwrap().version = val;
	}
	/// In order to ensure we always return an error on onion decode in compliance with [BOLT
	/// #4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md), we have to
	/// deserialize `OnionPacket`s contained in [`UpdateAddHTLC`] messages even if the ephemeral
	/// public key (here) is bogus, so we hold a [`Result`] instead of a [`PublicKey`] as we'd
	/// like.
	pub fn get_public_key(&self) -> crate::tuples::ResultPublicKeySecp256k1Error {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).public_key;
		match inner_val { Ok(ok_val) => crate::tuples::ResultPublicKeySecp256k1Error::Ok { value: Clone::clone(ok_val) }, Err(err_val) => crate::tuples::ResultPublicKeySecp256k1Error::Err { error: crate::Secp256k1Error::from_native(err_val) } }
	}
	/// In order to ensure we always return an error on onion decode in compliance with [BOLT
	/// #4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md), we have to
	/// deserialize `OnionPacket`s contained in [`UpdateAddHTLC`] messages even if the ephemeral
	/// public key (here) is bogus, so we hold a [`Result`] instead of a [`PublicKey`] as we'd
	/// like.
	pub fn set_public_key(&self, val: crate::tuples::ResultPublicKeySecp256k1Error) {
		self.inner.write().unwrap().public_key = match val { crate::tuples::ResultPublicKeySecp256k1Error::Ok { value } => Ok(value), crate::tuples::ResultPublicKeySecp256k1Error::Err { error } => Err(<bitcoin::secp256k1::Error>::from(error.into_native())) };
	}
	/// 1300 bytes encrypted payload for the next hop.
	pub fn get_hop_data(&self) -> crate::custom_types::Bytes1300 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hop_data;
		crate::custom_types::Bytes1300(*inner_val)
	}
	/// 1300 bytes encrypted payload for the next hop.
	pub fn set_hop_data(&self, val: crate::custom_types::Bytes1300) {
		self.inner.write().unwrap().hop_data = val.0;
	}
	/// HMAC to verify the integrity of hop_data.
	pub fn get_hmac(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hmac;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// HMAC to verify the integrity of hop_data.
	pub fn set_hmac(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().hmac = val.0;
	}
	/// Creates a copy of this OnionPacket: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// BOLT 4 onion packet including hop data for the next peer.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct TrampolineOnionPacket {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::msgs::TrampolineOnionPacket>,
}
impl core::fmt::Debug for TrampolineOnionPacket {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TrampolineOnionPacket {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for TrampolineOnionPacket {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl TrampolineOnionPacket {
	/// Constructs a new TrampolineOnionPacket given each field
	#[uniffi::constructor]
	pub fn new(version_arg: u8, public_key_arg: bitcoin::secp256k1::PublicKey, hop_data_arg: Vec<u8>, hmac_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::msgs::TrampolineOnionPacket {
			version: version_arg,
			public_key: public_key_arg,
			hop_data: hop_data_arg,
			hmac: hmac_arg.0,
		}) }
	}
	/// Serialize the TrampolineOnionPacket object into a byte array which can be read by TrampolineOnionPacket::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TrampolineOnionPacket from a byte array, created by TrampolineOnionPacket::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::msgs::TrampolineOnionPacket as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Bolt 04 version number
	pub fn get_version(&self) -> u8 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).version;
		*inner_val
	}
	/// Bolt 04 version number
	pub fn set_version(&self, val: u8) {
		self.inner.write().unwrap().version = val;
	}
	/// A random sepc256k1 point, used to build the ECDH shared secret to decrypt hop_data
	pub fn get_public_key(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).public_key;
		Clone::clone(inner_val)
	}
	/// A random sepc256k1 point, used to build the ECDH shared secret to decrypt hop_data
	pub fn set_public_key(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().public_key = val;
	}
	/// Encrypted payload for the next hop
	pub fn get_hop_data(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hop_data;
		inner_val.clone()
	}
	/// Encrypted payload for the next hop
	pub fn set_hop_data(&self, val: Vec<u8>) {
		self.inner.write().unwrap().hop_data = val;
	}
	/// HMAC to verify the integrity of hop_data
	pub fn get_hmac(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).hmac;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// HMAC to verify the integrity of hop_data
	pub fn set_hmac(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().hmac = val.0;
	}
	/// Creates a copy of this TrampolineOnionPacket: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
