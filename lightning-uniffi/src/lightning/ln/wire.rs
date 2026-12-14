// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Wire encoding/decoding for Lightning messages according to [BOLT #1], and for
//! custom message through the [`CustomMessageReader`] trait.
//!
//! [BOLT #1]: https://github.com/lightning/bolts/blob/master/01-messaging.md

/// Trait to be implemented by custom message (unrelated to the channel/gossip LN layers)
/// decoders.
///
/// (This is the interface implementations of CustomMessageReader written against these bindings implement. An
/// implementation is wrapped in an [`AnyCustomMessageReader`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyCustomMessageReader`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait CustomMessageReader: Send + Sync {
	/// Decodes a custom message to `CustomMessageType`. If the given message type is known to the
	/// implementation and the message could be decoded, must return `Ok(Some(message))`. If the
	/// message type is unknown to the implementation, must return `Ok(None)`. If a decoding error
	/// occur, must return `Err(DecodeError::X)` where `X` details the encountered error.
	fn read(&self, message_type: u16, buffer: Vec<u8>) -> Result<Option<std::sync::Arc<crate::lightning::ln::wire::AnyType>>, crate::lightning::ln::msgs::DecodeError>;
}

/// A holder for a (possibly foreign-language) implementation of CustomMessageReader, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct CustomMessageReaderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn CustomMessageReader>,
}
impl lightning::ln::wire::CustomMessageReader for CustomMessageReaderAdapter {
	type CustomMessage = crate::lightning::ln::wire::AnyType;
	fn read<R: lightning::util::ser::LengthLimitedRead>(&self, message_type: u16, buffer: &mut R) -> Result<Option<crate::lightning::ln::wire::AnyType>, lightning::ln::msgs::DecodeError> {
		let mut ret = self.inner.read(message_type, { let mut buf = Vec::new(); let _ = buffer.read_to_limit(&mut buf, u64::MAX); buf });
		match ret {
			Ok(res) => Ok(res.map(|inner_arg| Clone::clone(&*inner_arg))),
			Err(e) => Err(e.into_native()),
		}
	}
}

/// The implementation of CustomMessageReader an [`AnyCustomMessageReader`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`CustomMessageReader`] trait, called through its adapter.
/// This is what native code generic over a CustomMessageReader is instantiated with (through the [`AnyCustomMessageReader`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum CustomMessageReaderImpl {
	/// A [`crate::lightning::ln::peer_handler::IgnoringMessageHandler`]
	IgnoringMessageHandler(std::sync::Arc<crate::lightning::ln::peer_handler::IgnoringMessageHandler>),
	/// A [`crate::lightning_liquidity::LiquidityManagerSync`]
	LiquidityManagerSync(std::sync::Arc<crate::lightning_liquidity::LiquidityManagerSync>),
	/// A (possibly foreign-language) implementation of [`CustomMessageReader`]
	Foreign(CustomMessageReaderAdapter),
}
impl lightning::ln::wire::CustomMessageReader for CustomMessageReaderImpl {
	type CustomMessage = crate::lightning::ln::wire::AnyType;
	#[allow(unreachable_code)]
	#[inline]
	fn read<R: lightning::util::ser::LengthLimitedRead>(&self, message_type: u16, buffer: &mut R) -> Result<Option<crate::lightning::ln::wire::AnyType>, lightning::ln::msgs::DecodeError> {
		match self {
			CustomMessageReaderImpl::IgnoringMessageHandler(this_impl) => {
				let ret = lightning::ln::wire::CustomMessageReader::read(&*this_impl.inner.read().unwrap(), message_type, buffer);
				match ret { Ok(res) => Ok({ let res: Option<std::sync::Arc<crate::lightning::ln::wire::AnyType>> = res.map(|inner_ret| match inner_ret {}); res.map(|inner_arg| Clone::clone(&*inner_arg)) }), Err(e) => Err(e) }
			},
			CustomMessageReaderImpl::LiquidityManagerSync(this_impl) => {
				let ret = lightning::ln::wire::CustomMessageReader::read(&*this_impl.inner, message_type, buffer);
				match ret { Ok(res) => Ok({ let res: Option<std::sync::Arc<crate::lightning::ln::wire::AnyType>> = res.map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::wire::AnyType { inner: crate::lightning::ln::wire::TypeImpl::RawLSPSMessage(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::RawLSPSMessage { inner: std::sync::RwLock::new(inner_ret) })) })); res.map(|inner_arg| Clone::clone(&*inner_arg)) }), Err(e) => Err(e) }
			},
			CustomMessageReaderImpl::Foreign(this_impl) => lightning::ln::wire::CustomMessageReader::read(this_impl, message_type, buffer),
		}
	}
}

/// Some implementation of CustomMessageReader: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`IgnoringMessageHandler`], [`LiquidityManagerSync`]) return this from
/// their `as_custom_message_reader` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`CustomMessageReader`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyCustomMessageReader` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the
/// `AnyCustomMessageReader` itself right after passing it on. An implementation must not store an
/// `AnyCustomMessageReader` of itself, nor anything else which holds it - directly or through other
/// objects: neither would ever be freed. Make the `AnyCustomMessageReader` where it is passed
/// instead. An implementation which needs an object it was given to holds a weak reference (of its
/// language) to the very object the application keeps, or releases its reference at shutdown. See
/// "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyCustomMessageReader {
	/// The implementation held
	pub(crate) inner: CustomMessageReaderImpl,
}
impl core::ops::Deref for AnyCustomMessageReader {
	type Target = CustomMessageReaderImpl;
	fn deref(&self) -> &CustomMessageReaderImpl { &self.inner }
}
#[uniffi::export]
impl AnyCustomMessageReader {
	/// Wraps an implementation of the [`CustomMessageReader`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyCustomMessageReader` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn CustomMessageReader>) -> Self {
		Self { inner: CustomMessageReaderImpl::Foreign(CustomMessageReaderAdapter { inner: implementation }) }
	}
	/// Decodes a custom message to `CustomMessageType`. If the given message type is known to the
	/// implementation and the message could be decoded, must return `Ok(Some(message))`. If the
	/// message type is unknown to the implementation, must return `Ok(None)`. If a decoding error
	/// occur, must return `Err(DecodeError::X)` where `X` details the encountered error.
	pub fn read(&self, message_type: u16, buffer: Vec<u8>) -> Result<Option<std::sync::Arc<crate::lightning::ln::wire::AnyType>>, crate::lightning::ln::msgs::DecodeError> {
		let mut ret = lightning::ln::wire::CustomMessageReader::read(&self.inner, message_type, &mut &buffer[..]);
		match ret {
			Ok(res) => Ok(res.map(|inner_ret| std::sync::Arc::new(inner_ret))),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
}

/// Defines a type identifier for sending messages over the wire.
///
/// Messages implementing this trait specify a type and must be [`Writeable`].
///
/// (This is the interface implementations of Type written against these bindings implement. An
/// implementation is wrapped in an [`AnyType`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyType`]). An implementation
/// must not, in turn, keep alive anything which holds the implementation - directly or through
/// other objects: neither would ever be freed, nor would anything either of them holds. An
/// implementation which needs such an object holds a weak reference (of its language) to the very
/// object the application keeps, or releases its reference at shutdown. See "Object lifetimes and
/// reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait Type: Send + Sync {
	/// Returns the type identifying the message payload.
	fn type_id(&self) -> u16;
	/// Serialize the object into a byte array (its native serialized form)
	fn write(&self) -> Vec<u8>;
}

/// A holder for a (possibly foreign-language) implementation of Type, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct TypeAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Type>,
}
impl core::fmt::Debug for TypeAdapter {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("TypeAdapter")
	}
}
impl lightning::ln::wire::Type for TypeAdapter {
	fn type_id(&self) -> u16 {
		let mut ret = self.inner.type_id();
		ret
	}
}
impl lightning::util::ser::Writeable for TypeAdapter {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		w.write_all(&self.inner.write())
	}
}

/// The implementation of Type an [`AnyType`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`Type`] trait, called through its adapter.
/// This is what native code generic over a Type is instantiated with (through the [`AnyType`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum TypeImpl {
	/// A [`crate::lightning_liquidity::lsps0::ser::RawLSPSMessage`]
	RawLSPSMessage(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::RawLSPSMessage>),
	/// A (possibly foreign-language) implementation of [`Type`]
	Foreign(TypeAdapter),
}
impl core::fmt::Debug for TypeImpl {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("TypeImpl")
	}
}
impl core::fmt::Debug for AnyType {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("AnyType")
	}
}
impl lightning::ln::wire::Type for TypeImpl {
	#[inline]
	fn type_id(&self) -> u16 {
		match self {
			TypeImpl::RawLSPSMessage(this_impl) => lightning::ln::wire::Type::type_id(&*this_impl.inner.read().unwrap()),
			TypeImpl::Foreign(this_impl) => lightning::ln::wire::Type::type_id(this_impl),
		}
	}
}
impl lightning::util::ser::Writeable for TypeImpl {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		match self {
			TypeImpl::RawLSPSMessage(this_impl) => lightning::util::ser::Writeable::write(&*this_impl.inner.read().unwrap(), w),
			TypeImpl::Foreign(this_impl) => lightning::util::ser::Writeable::write(this_impl, w),
		}
	}
}

/// Some implementation of Type: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`RawLSPSMessage`]) return this from
/// their `as_type` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`Type`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyType` keeps the implementation it holds alive, and so does whatever it is passed to, for
/// as long as that holds it: the application may release the `AnyType` itself right after passing
/// it on. An implementation must not store an `AnyType` of itself, nor anything else which holds it
/// - directly or through other objects: neither would ever be freed. Make the `AnyType` where it is
/// passed instead. An implementation which needs an object it was given to holds a weak reference
/// (of its language) to the very object the application keeps, or releases its reference at
/// shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyType {
	/// The implementation held
	pub(crate) inner: TypeImpl,
}
impl core::ops::Deref for AnyType {
	type Target = TypeImpl;
	fn deref(&self) -> &TypeImpl { &self.inner }
}
impl lightning::ln::wire::Type for AnyType {
	#[inline]
	fn type_id(&self) -> u16 {
		lightning::ln::wire::Type::type_id(&self.inner)
	}
}
impl lightning::util::ser::Writeable for AnyType {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		lightning::util::ser::Writeable::write(&self.inner, w)
	}
}
#[uniffi::export]
impl AnyType {
	/// Wraps an implementation of the [`Type`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyType` keeps `implementation` alive, and so does whatever it is passed to, for
	/// as long as that holds it. Do not store it in `implementation` itself, which would then never be
	/// freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn Type>) -> Self {
		Self { inner: TypeImpl::Foreign(TypeAdapter { inner: implementation }) }
	}
	/// Returns the type identifying the message payload.
	pub fn type_id(&self) -> u16 {
		let mut ret = lightning::ln::wire::Type::type_id(&self.inner);
		ret
	}
	/// Serialize the object into a byte array (its native serialized form)
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}
