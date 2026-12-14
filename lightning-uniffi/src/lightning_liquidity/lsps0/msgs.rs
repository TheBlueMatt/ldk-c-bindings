// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message, request, and other primitive types used to implement LSPS0.

/// A `list_protocols` request.
///
/// Please refer to the [bLIP-50 / LSPS0
/// specification](https://github.com/lightning/blips/blob/master/blip-0050.md#lsps-specification-support-query)
/// for more information.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS0ListProtocolsRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsRequest>,
}
impl core::fmt::Debug for LSPS0ListProtocolsRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS0ListProtocolsRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS0ListProtocolsRequest {
	/// Constructs a new LSPS0ListProtocolsRequest given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsRequest {
		}) }
	}
	/// Constructs a LSPS0ListProtocolsRequest with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Creates a copy of this LSPS0ListProtocolsRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A response to a `list_protocols` request.
///
/// Please refer to the [bLIP-50 / LSPS0
/// specification](https://github.com/lightning/blips/blob/master/blip-0050.md#lsps-specification-support-query)
/// for more information.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct LSPS0ListProtocolsResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsResponse>,
}
impl core::fmt::Debug for LSPS0ListProtocolsResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS0ListProtocolsResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl LSPS0ListProtocolsResponse {
	/// Constructs a new LSPS0ListProtocolsResponse given each field
	#[uniffi::constructor]
	pub fn new(protocols_arg: Vec<u16>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsResponse {
			protocols: protocols_arg.into_iter().map(|inner_arg| inner_arg).collect(),
		}) }
	}
	/// A list of supported protocols.
	pub fn get_protocols(&self) -> Vec<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).protocols;
		inner_val.iter().map(|inner_val| *inner_val).collect()
	}
	/// A list of supported protocols.
	pub fn set_protocols(&self, val: Vec<u16>) {
		self.inner.write().unwrap().protocols = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// Creates a copy of this LSPS0ListProtocolsResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An bLIP-50 / LSPS0 protocol request.
///
/// Please refer to the [bLIP-50 / LSPS0
/// specification](https://github.com/lightning/blips/blob/master/blip-0050.md#lsps-specification-support-query)
/// for more information.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS0Request {
	/// A request calling `list_protocols`.
	ListProtocols(std::sync::Arc<crate::lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsRequest>),
}
impl LSPS0Request {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps0::msgs::LSPS0Request) -> Self {
		match native {
			lightning_liquidity::lsps0::msgs::LSPS0Request::ListProtocols(orig_a, ..) => LSPS0Request::ListProtocols(std::sync::Arc::new(crate::lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS0Request are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps0::msgs::LSPS0Request {
		match self {
			LSPS0Request::ListProtocols(orig_a) => lightning_liquidity::lsps0::msgs::LSPS0Request::ListProtocols({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Returns the method name associated with the given request variant.
#[uniffi::export]
pub fn lsps0_request_method(this: crate::lightning_liquidity::lsps0::msgs::LSPS0Request) -> String {
	let this_native = this.into_native();
	let mut ret = lightning_liquidity::lsps0::msgs::LSPS0Request::method(&this_native);
	ret.to_owned()
}

/// An bLIP-50 / LSPS0 protocol request.
///
/// Please refer to the [bLIP-50 / LSPS0
/// specification](https://github.com/lightning/blips/blob/master/blip-0050.md#lsps-specification-support-query)
/// for more information.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS0Response {
	/// A response to a `list_protocols` request.
	ListProtocols(std::sync::Arc<crate::lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsResponse>),
	/// An error response to a `list_protocols` request.
	ListProtocolsError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
}
impl LSPS0Response {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps0::msgs::LSPS0Response) -> Self {
		match native {
			lightning_liquidity::lsps0::msgs::LSPS0Response::ListProtocols(orig_a, ..) => LSPS0Response::ListProtocols(std::sync::Arc::new(crate::lightning_liquidity::lsps0::msgs::LSPS0ListProtocolsResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps0::msgs::LSPS0Response::ListProtocolsError(orig_a, ..) => LSPS0Response::ListProtocolsError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS0Response are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps0::msgs::LSPS0Response {
		match self {
			LSPS0Response::ListProtocols(orig_a) => lightning_liquidity::lsps0::msgs::LSPS0Response::ListProtocols({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS0Response::ListProtocolsError(orig_a) => lightning_liquidity::lsps0::msgs::LSPS0Response::ListProtocolsError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// An bLIP-50 / LSPS0 protocol message.
///
/// Please refer to the [bLIP-50 / LSPS0
/// specification](https://github.com/lightning/blips/blob/master/blip-0050.md#lsps-specification-support-query)
/// for more information.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS0Message {
	/// A request variant.
	Request(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps0::msgs::LSPS0Request),
	/// A response variant.
	Response(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps0::msgs::LSPS0Response),
}
impl LSPS0Message {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps0::msgs::LSPS0Message) -> Self {
		match native {
			lightning_liquidity::lsps0::msgs::LSPS0Message::Request(orig_a, orig_b, ..) => LSPS0Message::Request(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps0::msgs::LSPS0Request::from_native(orig_b)),
			lightning_liquidity::lsps0::msgs::LSPS0Message::Response(orig_a, orig_b, ..) => LSPS0Message::Response(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps0::msgs::LSPS0Response::from_native(orig_b)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS0Message are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps0::msgs::LSPS0Message {
		match self {
			LSPS0Message::Request(orig_a, orig_b) => lightning_liquidity::lsps0::msgs::LSPS0Message::Request({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
			LSPS0Message::Response(orig_a, orig_b) => lightning_liquidity::lsps0::msgs::LSPS0Message::Response({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
		}
	}
}

/// Tries to convert a LSPSMessage into a LSPS0Message (the native type's `TryFrom<LSPSMessage>` implementation)
#[uniffi::export]
pub fn lsps0_message_try_from_lsps_message(value: crate::lightning_liquidity::lsps0::ser::LSPSMessage) -> Result<crate::lightning_liquidity::lsps0::msgs::LSPS0Message, crate::UnitError> {
	match <lightning_liquidity::lsps0::msgs::LSPS0Message as core::convert::TryFrom<lightning_liquidity::lsps0::ser::LSPSMessage>>::try_from(value.into_native()) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps0::msgs::LSPS0Message::from_native(&res)),
		Err(()) => Err(crate::UnitError::Unit),
	}
}
