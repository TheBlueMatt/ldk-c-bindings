// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains basic data types that allow for the (de-)seralization of LSPS messages in the JSON-RPC 2.0 format.
//!
//! Please refer to the [bLIP-50 / LSPS0
//! specification](https://github.com/lightning/blips/blob/master/blip-0050.md) for more
//! information.

/// Lightning message type used by LSPS protocols.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct RawLSPSMessage {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps0::ser::RawLSPSMessage>,
}
impl core::fmt::Debug for RawLSPSMessage {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RawLSPSMessage {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl RawLSPSMessage {
	/// Constructs a new RawLSPSMessage given each field
	#[uniffi::constructor]
	pub fn new(payload_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps0::ser::RawLSPSMessage {
			payload: payload_arg,
		}) }
	}
	/// Serialize the RawLSPSMessage object into a byte array which can be read by RawLSPSMessage::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a RawLSPSMessage from a byte array, created by RawLSPSMessage::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps0::ser::RawLSPSMessage as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The raw string payload that holds the actual message.
	pub fn get_payload(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payload;
		inner_val.clone()
	}
	/// The raw string payload that holds the actual message.
	pub fn set_payload(&self, val: String) {
		self.inner.write().unwrap().payload = val;
	}
	/// Creates a copy of this RawLSPSMessage: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

#[uniffi::export]
impl RawLSPSMessage {
	/// This RawLSPSMessage as an implementation of Type (its native implementation of the trait): an
	/// [`AnyType`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_type(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::ln::wire::AnyType> {
		std::sync::Arc::new(crate::lightning::ln::wire::AnyType { inner: crate::lightning::ln::wire::TypeImpl::RawLSPSMessage(self) })
	}
}

/// A JSON-RPC request's `id`.
///
/// Please refer to the [JSON-RPC 2.0 specification](https://www.jsonrpc.org/specification#request_object) for
/// more information.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct LSPSRequestId {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps0::ser::LSPSRequestId>,
}
impl core::fmt::Debug for LSPSRequestId {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPSRequestId {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for LSPSRequestId {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl LSPSRequestId {
	/// Constructs a new LSPSRequestId given each field
	#[uniffi::constructor]
	pub fn new(a_arg: String) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps0::ser::LSPSRequestId(
			a_arg,
		)) }
	}
	/// Serialize the LSPSRequestId object into a byte array which can be read by LSPSRequestId::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPSRequestId from a byte array, created by LSPSRequestId::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps0::ser::LSPSRequestId as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	pub fn get_a(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		inner_val.clone()
	}
	pub fn set_a(&self, val: String) {
		self.inner.write().unwrap().0 = val;
	}
	/// Creates a copy of this LSPSRequestId: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An object representing datetimes as described in bLIP-50 / LSPS0.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct LSPSDateTime {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps0::ser::LSPSDateTime>,
}
impl core::fmt::Debug for LSPSDateTime {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for LSPSDateTime {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPSDateTime {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for LSPSDateTime {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl LSPSDateTime {
	/// Serialize the LSPSDateTime object into a byte array which can be read by LSPSDateTime::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPSDateTime from a byte array, created by LSPSDateTime::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps0::ser::LSPSDateTime as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Parse a LSPSDateTime from its string representation
	#[uniffi::constructor]
	pub fn from_str(s: String) -> Result<Self, crate::UnitError> {
		match <lightning_liquidity::lsps0::ser::LSPSDateTime as core::str::FromStr>::from_str(&s) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Creates a copy of this LSPSDateTime: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the LSPSDateTime as RFC3339 formatted string.
	pub fn to_rfc3339(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_rfc3339();
		ret
	}
	/// Returns if the given time is in the past.
	pub fn is_past(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_past();
		ret
	}
	/// Returns the elapsed duration from `other` to `self`, or zero if `other` is later.
	pub fn duration_since(&self, other: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>) -> std::time::Duration {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.duration_since(&*other.inner.read().unwrap());
		ret
	}
	/// Returns the time in seconds since the unix epoch.
	#[uniffi::constructor]
	pub fn new_from_duration_since_epoch(duration: std::time::Duration) -> Self {
		let mut ret = <lightning_liquidity::lsps0::ser::LSPSDateTime>::new_from_duration_since_epoch(duration);
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// An error returned in response to an JSON-RPC request.
///
/// Please refer to the [JSON-RPC 2.0 specification](https://www.jsonrpc.org/specification#error_object) for
/// more information.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPSResponseError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps0::ser::LSPSResponseError>,
}
impl core::fmt::Debug for LSPSResponseError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPSResponseError {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPSResponseError {
	/// Constructs a new LSPSResponseError given each field
	#[uniffi::constructor]
	pub fn new(code_arg: i32, message_arg: String, data_arg: Option<String>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps0::ser::LSPSResponseError {
			code: code_arg,
			message: message_arg,
			data: data_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Constructs a LSPSResponseError from a LSPS5ProtocolError
	#[uniffi::constructor]
	pub fn from_lsps5_protocol_error(value: crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps0::ser::LSPSResponseError::from(value.into_native())) }
	}
	/// Constructs a LSPSResponseError from a LSPS5Error
	#[uniffi::constructor]
	pub fn from_lsps5_error(value: crate::lightning_liquidity::lsps5::msgs::LSPS5Error) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps0::ser::LSPSResponseError::from(value.into_native())) }
	}
	/// A number that indicates the error type that occurred.
	pub fn get_code(&self) -> i32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).code;
		*inner_val
	}
	/// A number that indicates the error type that occurred.
	pub fn set_code(&self, val: i32) {
		self.inner.write().unwrap().code = val;
	}
	/// A string providing a short description of the error.
	pub fn get_message(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).message;
		inner_val.clone()
	}
	/// A string providing a short description of the error.
	pub fn set_message(&self, val: String) {
		self.inner.write().unwrap().message = val;
	}
	/// A primitive or structured value that contains additional information about the error.
	pub fn get_data(&self) -> Option<String> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).data;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
	/// A primitive or structured value that contains additional information about the error.
	pub fn set_data(&self, val: Option<String>) {
		self.inner.write().unwrap().data = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this LSPSResponseError: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A (de-)serializable LSPS message allowing to be sent over the wire.
#[derive(Clone, uniffi::Enum)]
pub enum LSPSMessage {
	/// An invalid variant.
	Invalid(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
	/// An LSPS0 message.
	LSPS0(crate::lightning_liquidity::lsps0::msgs::LSPS0Message),
	/// An LSPS1 message.
	LSPS1(crate::lightning_liquidity::lsps1::msgs::LSPS1Message),
	/// An LSPS2 message.
	LSPS2(crate::lightning_liquidity::lsps2::msgs::LSPS2Message),
	/// An LSPS5 message.
	LSPS5(crate::lightning_liquidity::lsps5::msgs::LSPS5Message),
}
impl LSPSMessage {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps0::ser::LSPSMessage) -> Self {
		match native {
			lightning_liquidity::lsps0::ser::LSPSMessage::Invalid(orig_a, ..) => LSPSMessage::Invalid(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps0::ser::LSPSMessage::LSPS0(orig_a, ..) => LSPSMessage::LSPS0(crate::lightning_liquidity::lsps0::msgs::LSPS0Message::from_native(orig_a)),
			lightning_liquidity::lsps0::ser::LSPSMessage::LSPS1(orig_a, ..) => LSPSMessage::LSPS1(crate::lightning_liquidity::lsps1::msgs::LSPS1Message::from_native(orig_a)),
			lightning_liquidity::lsps0::ser::LSPSMessage::LSPS2(orig_a, ..) => LSPSMessage::LSPS2(crate::lightning_liquidity::lsps2::msgs::LSPS2Message::from_native(orig_a)),
			lightning_liquidity::lsps0::ser::LSPSMessage::LSPS5(orig_a, ..) => LSPSMessage::LSPS5(crate::lightning_liquidity::lsps5::msgs::LSPS5Message::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPSMessage are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps0::ser::LSPSMessage {
		match self {
			LSPSMessage::Invalid(orig_a) => lightning_liquidity::lsps0::ser::LSPSMessage::Invalid({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPSMessage::LSPS0(orig_a) => lightning_liquidity::lsps0::ser::LSPSMessage::LSPS0(orig_a.into_native()),
			LSPSMessage::LSPS1(orig_a) => lightning_liquidity::lsps0::ser::LSPSMessage::LSPS1(orig_a.into_native()),
			LSPSMessage::LSPS2(orig_a) => lightning_liquidity::lsps0::ser::LSPSMessage::LSPS2(orig_a.into_native()),
			LSPSMessage::LSPS5(orig_a) => lightning_liquidity::lsps0::ser::LSPSMessage::LSPS5(orig_a.into_native()),
		}
	}
}

/// Constructs a LSPSMessage from a LSPS0Message
#[uniffi::export]
pub fn lsps_message_from_lsps0_message(value: crate::lightning_liquidity::lsps0::msgs::LSPS0Message) -> crate::lightning_liquidity::lsps0::ser::LSPSMessage {
	crate::lightning_liquidity::lsps0::ser::LSPSMessage::from_native(&lightning_liquidity::lsps0::ser::LSPSMessage::from(value.into_native()))
}

/// Constructs a LSPSMessage from a LSPS5Message
#[uniffi::export]
pub fn lsps_message_from_lsps5_message(value: crate::lightning_liquidity::lsps5::msgs::LSPS5Message) -> crate::lightning_liquidity::lsps0::ser::LSPSMessage {
	crate::lightning_liquidity::lsps0::ser::LSPSMessage::from_native(&lightning_liquidity::lsps0::ser::LSPSMessage::from(value.into_native()))
}

/// Constructs a LSPSMessage from a LSPS2Message
#[uniffi::export]
pub fn lsps_message_from_lsps2_message(value: crate::lightning_liquidity::lsps2::msgs::LSPS2Message) -> crate::lightning_liquidity::lsps0::ser::LSPSMessage {
	crate::lightning_liquidity::lsps0::ser::LSPSMessage::from_native(&lightning_liquidity::lsps0::ser::LSPSMessage::from(value.into_native()))
}

/// Constructs a LSPSMessage from a LSPS1Message
#[uniffi::export]
pub fn lsps_message_from_lsps1_message(value: crate::lightning_liquidity::lsps1::msgs::LSPS1Message) -> crate::lightning_liquidity::lsps0::ser::LSPSMessage {
	crate::lightning_liquidity::lsps0::ser::LSPSMessage::from_native(&lightning_liquidity::lsps0::ser::LSPSMessage::from(value.into_native()))
}

/// The Lightning message type id for LSPS messages.
///
/// (The native constant `lightning_liquidity::lsps0::ser::LSPS_MESSAGE_TYPE_ID`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps_message_type_id() -> u16 {
	let mut ret = lightning_liquidity::lsps0::ser::LSPS_MESSAGE_TYPE_ID;
	ret
}
