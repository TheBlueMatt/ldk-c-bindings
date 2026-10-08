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
#[uniffi::export(with_foreign)]
pub trait CustomMessageReader: Send + Sync {
	/// Decodes a custom message to `CustomMessageType`. If the given message type is known to the
	/// implementation and the message could be decoded, must return `Ok(Some(message))`. If the
	/// message type is unknown to the implementation, must return `Ok(None)`. If a decoding error
	/// occur, must return `Err(DecodeError::X)` where `X` details the encountered error.
	fn read(&self, message_type: u16, buffer: Vec<u8>) -> Result<Option<std::sync::Arc<dyn crate::lightning::ln::wire::Type>>, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of CustomMessageReader,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct CustomMessageReaderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn CustomMessageReader>,
}
/// Transparent view through which [`CustomMessageReaderAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct CustomMessageReaderAdapterRef(CustomMessageReaderAdapter);
impl core::ops::Deref for CustomMessageReaderAdapter {
	type Target = CustomMessageReaderAdapterRef;
	fn deref(&self) -> &CustomMessageReaderAdapterRef {
		// SAFETY: CustomMessageReaderAdapterRef is a repr(transparent) wrapper around CustomMessageReaderAdapter
		unsafe { &*(self as *const CustomMessageReaderAdapter as *const CustomMessageReaderAdapterRef) }
	}
}
impl Clone for CustomMessageReaderAdapterRef {
	fn clone(&self) -> Self { CustomMessageReaderAdapterRef(self.0.clone()) }
}
impl lightning::ln::wire::CustomMessageReader for CustomMessageReaderAdapterRef {
	type CustomMessage = crate::lightning::ln::wire::TypeAdapter;
	fn read<R: lightning::util::ser::LengthLimitedRead>(&self, message_type: u16, buffer: &mut R) -> Result<Option<crate::lightning::ln::wire::TypeAdapter>, lightning::ln::msgs::DecodeError> {
		let mut ret = self.0.inner.read(message_type, { let mut buf = Vec::new(); let _ = buffer.read_to_limit(&mut buf, u64::MAX); buf });
		match ret {
			Ok(res) => Ok(res.map(|inner_arg| crate::lightning::ln::wire::TypeAdapter { inner: inner_arg })),
			Err(e) => Err({ let _ = e; lightning::ln::msgs::DecodeError::InvalidValue }),
		}
	}
}

/// Defines a type identifier for sending messages over the wire.
///
/// Messages implementing this trait specify a type and must be [`Writeable`].
#[uniffi::export(with_foreign)]
pub trait Type: Send + Sync {
	/// Returns the type identifying the message payload.
	fn type_id(&self) -> u16;
	/// Serialize the object into a byte array (its native serialized form)
	fn write(&self) -> Vec<u8>;
}

/// A holder for a (possibly foreign-language) implementation of Type,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct TypeAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Type>,
}
/// Transparent view through which [`TypeAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct TypeAdapterRef(TypeAdapter);
impl core::ops::Deref for TypeAdapter {
	type Target = TypeAdapterRef;
	fn deref(&self) -> &TypeAdapterRef {
		// SAFETY: TypeAdapterRef is a repr(transparent) wrapper around TypeAdapter
		unsafe { &*(self as *const TypeAdapter as *const TypeAdapterRef) }
	}
}
impl Clone for TypeAdapterRef {
	fn clone(&self) -> Self { TypeAdapterRef(self.0.clone()) }
}
impl core::fmt::Debug for TypeAdapter {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("TypeAdapter")
	}
}
impl core::fmt::Debug for TypeAdapterRef {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("TypeAdapter")
	}
}
impl lightning::ln::wire::Type for TypeAdapterRef {
	fn type_id(&self) -> u16 {
		let mut ret = self.0.inner.type_id();
		ret
	}
}
impl lightning::util::ser::Writeable for TypeAdapterRef {
	fn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> {
		w.write_all(&self.0.inner.write())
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
