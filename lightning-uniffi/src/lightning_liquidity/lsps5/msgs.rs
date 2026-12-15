// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! LSPS5 message formats for webhook registration

/// Protocol errors defined in the LSPS5/bLIP-55 specification.
///
/// These errors are sent over JSON-RPC when protocol-level validation fails
/// and correspond directly to error codes defined in the LSPS5 specification.
/// LSPs must use these errors when rejecting client requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum LSPS5ProtocolError {
	/// App name exceeds the maximum allowed length of 64 bytes.
	///
	/// Sent when registering a webhook with an app name longer than MAX_APP_NAME_LENGTH.
	AppNameTooLong,
	/// Webhook URL exceeds the maximum allowed length of 1024 bytes.
	///
	/// Sent when registering a webhook with a URL longer than MAX_WEBHOOK_URL_LENGTH.
	WebhookUrlTooLong,
	/// Webhook URL is not a valid URL.
	///
	/// Sent when the provided webhook URL cannot be parsed or is syntactically invalid.
	UrlParse,
	/// Webhook URL does not use HTTPS.
	///
	/// The LSPS5 specification requires all webhook URLs to use HTTPS.
	UnsupportedProtocol,
	/// Client has reached their maximum allowed number of webhooks.
	TooManyWebhooks,
	/// The specified app name was not found in the registered webhooks.
	///
	/// Sent when trying to update or remove a webhook that doesn't exist.
	AppNameNotFound,
	/// An unspecified or unexpected error occurred.
	UnknownError,
	/// Error during serialization of LSPS5 webhook notification.
	SerializationError,
	/// A notification was sent too frequently.
	///
	/// This error indicates that the LSP is sending notifications
	/// too quickly, violating the notification cooldown [`NOTIFICATION_COOLDOWN_TIME`]
	///
	/// [`NOTIFICATION_COOLDOWN_TIME`]: super::service::NOTIFICATION_COOLDOWN_TIME
	SlowDownError,
	/// Request rejected because the client has no prior activity with the LSP (no open channel and no active LSPS1 or LSPS2 flow). The client should first open a channel
	/// or initiate an LSPS1/LSPS2 interaction before retrying.
	NoPriorActivityError,
}
impl LSPS5ProtocolError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> Self {
		match native {
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::AppNameTooLong => LSPS5ProtocolError::AppNameTooLong,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::WebhookUrlTooLong => LSPS5ProtocolError::WebhookUrlTooLong,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::UrlParse => LSPS5ProtocolError::UrlParse,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::UnsupportedProtocol => LSPS5ProtocolError::UnsupportedProtocol,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::TooManyWebhooks => LSPS5ProtocolError::TooManyWebhooks,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::AppNameNotFound => LSPS5ProtocolError::AppNameNotFound,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::UnknownError => LSPS5ProtocolError::UnknownError,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::SerializationError => LSPS5ProtocolError::SerializationError,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::SlowDownError => LSPS5ProtocolError::SlowDownError,
			lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::NoPriorActivityError => LSPS5ProtocolError::NoPriorActivityError,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5ProtocolError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_liquidity::lsps5::msgs::LSPS5ProtocolError {
		match self {
			LSPS5ProtocolError::AppNameTooLong => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::AppNameTooLong,
			LSPS5ProtocolError::WebhookUrlTooLong => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::WebhookUrlTooLong,
			LSPS5ProtocolError::UrlParse => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::UrlParse,
			LSPS5ProtocolError::UnsupportedProtocol => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::UnsupportedProtocol,
			LSPS5ProtocolError::TooManyWebhooks => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::TooManyWebhooks,
			LSPS5ProtocolError::AppNameNotFound => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::AppNameNotFound,
			LSPS5ProtocolError::UnknownError => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::UnknownError,
			LSPS5ProtocolError::SerializationError => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::SerializationError,
			LSPS5ProtocolError::SlowDownError => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::SlowDownError,
			LSPS5ProtocolError::NoPriorActivityError => lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::NoPriorActivityError,
		}
	}
}
impl core::fmt::Display for LSPS5ProtocolError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			LSPS5ProtocolError::AppNameTooLong { .. } => "AppNameTooLong",
			LSPS5ProtocolError::WebhookUrlTooLong { .. } => "WebhookUrlTooLong",
			LSPS5ProtocolError::UrlParse { .. } => "UrlParse",
			LSPS5ProtocolError::UnsupportedProtocol { .. } => "UnsupportedProtocol",
			LSPS5ProtocolError::TooManyWebhooks { .. } => "TooManyWebhooks",
			LSPS5ProtocolError::AppNameNotFound { .. } => "AppNameNotFound",
			LSPS5ProtocolError::UnknownError { .. } => "UnknownError",
			LSPS5ProtocolError::SerializationError { .. } => "SerializationError",
			LSPS5ProtocolError::SlowDownError { .. } => "SlowDownError",
			LSPS5ProtocolError::NoPriorActivityError { .. } => "NoPriorActivityError",
		})
	}
}
impl std::error::Error for LSPS5ProtocolError {}

/// Constructs a LSPS5ProtocolError from a LSPSResponseError
#[uniffi::export]
pub fn lsps5_protocol_error_from_lsps_response_error(value: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>) -> crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError {
	crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from_native(&lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) }))
}

/// The error code for the LSPS5 protocol error.
#[uniffi::export]
pub fn lsps5_protocol_error_code(this: crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> i32 {
	let this_native = this.into_native();
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::code(&this_native);
	ret
}

/// The error message for the LSPS5 protocol error.
#[uniffi::export]
pub fn lsps5_protocol_error_message(this: crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> String {
	let this_native = this.into_native();
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::message(&this_native);
	ret.to_owned()
}

/// Client-side validation and processing errors.
///
/// Unlike LSPS5ProtocolError, these errors are not part of the LSPS5 specification
/// and are meant for internal use in the client implementation. They represent
/// failures when parsing, validating, or processing webhook notifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum LSPS5ClientError {
	/// Signature verification failed.
	///
	/// The cryptographic signature from the LSP node doesn't validate.
	InvalidSignature,
	/// Detected a reused notification signature.
	///
	/// Indicates a potential replay attack where a previously seen
	/// notification signature was reused.
	ReplayAttack,
	/// Error during serialization of LSPS5 webhook notification.
	SerializationError,
}
impl LSPS5ClientError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> Self {
		match native {
			lightning_liquidity::lsps5::msgs::LSPS5ClientError::InvalidSignature => LSPS5ClientError::InvalidSignature,
			lightning_liquidity::lsps5::msgs::LSPS5ClientError::ReplayAttack => LSPS5ClientError::ReplayAttack,
			lightning_liquidity::lsps5::msgs::LSPS5ClientError::SerializationError => LSPS5ClientError::SerializationError,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5ClientError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning_liquidity::lsps5::msgs::LSPS5ClientError {
		match self {
			LSPS5ClientError::InvalidSignature => lightning_liquidity::lsps5::msgs::LSPS5ClientError::InvalidSignature,
			LSPS5ClientError::ReplayAttack => lightning_liquidity::lsps5::msgs::LSPS5ClientError::ReplayAttack,
			LSPS5ClientError::SerializationError => lightning_liquidity::lsps5::msgs::LSPS5ClientError::SerializationError,
		}
	}
}
impl core::fmt::Display for LSPS5ClientError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			LSPS5ClientError::InvalidSignature { .. } => "InvalidSignature",
			LSPS5ClientError::ReplayAttack { .. } => "ReplayAttack",
			LSPS5ClientError::SerializationError { .. } => "SerializationError",
		})
	}
}
impl std::error::Error for LSPS5ClientError {}

/// The error code for the client error.
#[uniffi::export]
pub fn lsps5_client_error_code(this: crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> i32 {
	let this_native = this.into_native();
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5ClientError::code(&this_native);
	ret
}

/// The error message for the client error.
#[uniffi::export]
pub fn lsps5_client_error_message(this: crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> String {
	let this_native = this.into_native();
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5ClientError::message(&this_native);
	ret.to_owned()
}

/// Combined error type for LSPS5 client and protocol errors.
///
/// This enum wraps both specification-defined protocol errors and
/// client-side processing errors into a single error type for use
/// throughout the LSPS5 implementation.
#[derive(Clone, uniffi::Error)]
pub enum LSPS5Error {
	/// An error defined in the LSPS5 specification.
	///
	/// This represents errors that are part of the formal protocol.
	Protocol(crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError),
	/// A client-side processing error.
	///
	/// This represents errors that occur during client-side handling
	/// of notifications or other validation.
	Client(crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError),
}
impl LSPS5Error {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::msgs::LSPS5Error) -> Self {
		match native {
			lightning_liquidity::lsps5::msgs::LSPS5Error::Protocol(orig_a, ..) => LSPS5Error::Protocol(crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from_native(orig_a)),
			lightning_liquidity::lsps5::msgs::LSPS5Error::Client(orig_a, ..) => LSPS5Error::Client(crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError::from_native(orig_a)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5Error are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps5::msgs::LSPS5Error {
		match self {
			LSPS5Error::Protocol(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Error::Protocol(orig_a.into_native()),
			LSPS5Error::Client(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Error::Client(orig_a.into_native()),
		}
	}
}
impl core::fmt::Display for LSPS5Error {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			LSPS5Error::Protocol { .. } => "Protocol",
			LSPS5Error::Client { .. } => "Client",
		})
	}
}
impl core::fmt::Debug for LSPS5Error {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for LSPS5Error {}

/// Constructs a LSPS5Error from a LSPS5ProtocolError
#[uniffi::export]
pub fn lsps5_error_from_lsps5_protocol_error(value: crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> crate::lightning_liquidity::lsps5::msgs::LSPS5Error {
	crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&lightning_liquidity::lsps5::msgs::LSPS5Error::from(value.into_native()))
}

/// Constructs a LSPS5Error from a LSPS5ClientError
#[uniffi::export]
pub fn lsps5_error_from_lsps5_client_error(value: crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> crate::lightning_liquidity::lsps5::msgs::LSPS5Error {
	crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&lightning_liquidity::lsps5::msgs::LSPS5Error::from(value.into_native()))
}

/// Constructs a LSPS5Error from a LSPSResponseError
#[uniffi::export]
pub fn lsps5_error_from_lsps_response_error(value: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>) -> crate::lightning_liquidity::lsps5::msgs::LSPS5Error {
	crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&lightning_liquidity::lsps5::msgs::LSPS5Error::from({ let inner_lock = value.inner.read().unwrap(); Clone::clone(&*inner_lock) }))
}

/// App name for LSPS5 webhooks.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct LSPS5AppName {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::LSPS5AppName>,
}
impl core::fmt::Debug for LSPS5AppName {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for LSPS5AppName {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS5AppName {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for LSPS5AppName {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl LSPS5AppName {
	/// Serialize the LSPS5AppName object into a byte array which can be read by LSPS5AppName::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS5AppName from a byte array, created by LSPS5AppName::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps5::msgs::LSPS5AppName as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this LSPS5AppName: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a new LSPS5 app name.
	#[uniffi::constructor]
	pub fn new(app_name: String) -> Result<Self, crate::lightning_liquidity::lsps5::msgs::LSPS5Error> {
		let mut ret = <lightning_liquidity::lsps5::msgs::LSPS5AppName>::new(app_name);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&e)),
		}
	}
	/// Create a new LSPS5 app name from a regular String.
	#[uniffi::constructor]
	pub fn from_string(app_name: String) -> Result<Self, crate::lightning_liquidity::lsps5::msgs::LSPS5Error> {
		let mut ret = <lightning_liquidity::lsps5::msgs::LSPS5AppName>::from_string(app_name);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&e)),
		}
	}
	/// Get the app name as a string.
	pub fn as_str(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_str();
		ret.to_owned()
	}
	/// The `str` which this LSPS5AppName can be borrowed as (the native type's
	/// `AsRef<str>` implementation).
	pub fn as_string(&self) -> String {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning_liquidity::lsps5::msgs::LSPS5AppName as core::convert::AsRef<str>>::as_ref(&*this_guard);
		ret.to_owned()
	}
}

/// URL for LSPS5 webhooks.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display, Eq, Hash)]
pub struct LSPS5WebhookUrl {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>,
}
impl core::fmt::Debug for LSPS5WebhookUrl {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for LSPS5WebhookUrl {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for LSPS5WebhookUrl {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for LSPS5WebhookUrl {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl LSPS5WebhookUrl {
	/// Serialize the LSPS5WebhookUrl object into a byte array which can be read by LSPS5WebhookUrl::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a LSPS5WebhookUrl from a byte array, created by LSPS5WebhookUrl::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this LSPS5WebhookUrl: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a new LSPS5 webhook URL.
	#[uniffi::constructor]
	pub fn new(url: String) -> Result<Self, crate::lightning_liquidity::lsps5::msgs::LSPS5Error> {
		let mut ret = <lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>::new(url);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&e)),
		}
	}
	/// Create a new LSPS5 webhook URL from a regular String.
	#[uniffi::constructor]
	pub fn from_string(url: String) -> Result<Self, crate::lightning_liquidity::lsps5::msgs::LSPS5Error> {
		let mut ret = <lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>::from_string(url);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(&e)),
		}
	}
	/// Get the webhook URL as a string.
	pub fn as_str(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.as_str();
		ret.to_owned()
	}
	/// The `str` which this LSPS5WebhookUrl can be borrowed as (the native type's
	/// `AsRef<str>` implementation).
	pub fn as_string(&self) -> String {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl as core::convert::AsRef<str>>::as_ref(&*this_guard);
		ret.to_owned()
	}
}

/// Parameters for `lsps5.set_webhook` request.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SetWebhookRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::SetWebhookRequest>,
}
impl core::fmt::Debug for SetWebhookRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SetWebhookRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SetWebhookRequest {
	/// Constructs a new SetWebhookRequest given each field
	#[uniffi::constructor]
	pub fn new(app_name_arg: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>, webhook_arg: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::msgs::SetWebhookRequest {
			app_name: { let inner_lock = app_name_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			webhook: { let inner_lock = webhook_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Human-readable name for the webhook.
	///
	/// The returned value is a copy: changing it does not change this SetWebhookRequest. To change this
	/// SetWebhookRequest, pass the changed value to `set_app_name`.
	pub fn get_app_name(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).app_name;
		std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Human-readable name for the webhook.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SetWebhookRequest.
	pub fn set_app_name(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>) {
		self.inner.write().unwrap().app_name = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// URL of the webhook.
	///
	/// The returned value is a copy: changing it does not change this SetWebhookRequest. To change this
	/// SetWebhookRequest, pass the changed value to `set_webhook`.
	pub fn get_webhook(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).webhook;
		std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// URL of the webhook.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this SetWebhookRequest.
	pub fn set_webhook(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>) {
		self.inner.write().unwrap().webhook = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this SetWebhookRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Response for `lsps5.set_webhook`.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct SetWebhookResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::SetWebhookResponse>,
}
impl core::fmt::Debug for SetWebhookResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for SetWebhookResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl SetWebhookResponse {
	/// Constructs a new SetWebhookResponse given each field
	#[uniffi::constructor]
	pub fn new(num_webhooks_arg: u32, max_webhooks_arg: u32, no_change_arg: bool) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::msgs::SetWebhookResponse {
			num_webhooks: num_webhooks_arg,
			max_webhooks: max_webhooks_arg,
			no_change: no_change_arg,
		}) }
	}
	/// Current number of webhooks registered for this client.
	pub fn get_num_webhooks(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).num_webhooks;
		*inner_val
	}
	/// Current number of webhooks registered for this client.
	pub fn set_num_webhooks(&self, val: u32) {
		self.inner.write().unwrap().num_webhooks = val;
	}
	/// Maximum number of webhooks allowed by LSP.
	pub fn get_max_webhooks(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_webhooks;
		*inner_val
	}
	/// Maximum number of webhooks allowed by LSP.
	pub fn set_max_webhooks(&self, val: u32) {
		self.inner.write().unwrap().max_webhooks = val;
	}
	/// Whether this is an unchanged registration.
	pub fn get_no_change(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).no_change;
		*inner_val
	}
	/// Whether this is an unchanged registration.
	pub fn set_no_change(&self, val: bool) {
		self.inner.write().unwrap().no_change = val;
	}
	/// Creates a copy of this SetWebhookResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Parameters for `lsps5.list_webhooks` request.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ListWebhooksRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::ListWebhooksRequest>,
}
impl core::fmt::Debug for ListWebhooksRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ListWebhooksRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ListWebhooksRequest {
	/// Constructs a new ListWebhooksRequest given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::msgs::ListWebhooksRequest {
		}) }
	}
	/// Constructs a ListWebhooksRequest with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Creates a copy of this ListWebhooksRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Response for `lsps5.list_webhooks`.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ListWebhooksResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::ListWebhooksResponse>,
}
impl core::fmt::Debug for ListWebhooksResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ListWebhooksResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ListWebhooksResponse {
	/// Constructs a new ListWebhooksResponse given each field
	#[uniffi::constructor]
	pub fn new(app_names_arg: Vec<std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>>, max_webhooks_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::msgs::ListWebhooksResponse {
			app_names: app_names_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			max_webhooks: max_webhooks_arg,
		}) }
	}
	/// List of app_names with registered webhooks.
	///
	/// The returned value is a copy: changing it does not change this ListWebhooksResponse. To change this
	/// ListWebhooksResponse, pass the changed value to `set_app_names`.
	pub fn get_app_names(&self) -> Vec<std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).app_names;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// List of app_names with registered webhooks.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ListWebhooksResponse.
	pub fn set_app_names(&self, val: Vec<std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>>) {
		self.inner.write().unwrap().app_names = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// Maximum number of webhooks allowed by LSP.
	pub fn get_max_webhooks(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).max_webhooks;
		*inner_val
	}
	/// Maximum number of webhooks allowed by LSP.
	pub fn set_max_webhooks(&self, val: u32) {
		self.inner.write().unwrap().max_webhooks = val;
	}
	/// Creates a copy of this ListWebhooksResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Parameters for `lsps5.remove_webhook` request.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct RemoveWebhookRequest {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::RemoveWebhookRequest>,
}
impl core::fmt::Debug for RemoveWebhookRequest {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RemoveWebhookRequest {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl RemoveWebhookRequest {
	/// Constructs a new RemoveWebhookRequest given each field
	#[uniffi::constructor]
	pub fn new(app_name_arg: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::msgs::RemoveWebhookRequest {
			app_name: { let inner_lock = app_name_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// App name identifying the webhook to remove.
	///
	/// The returned value is a copy: changing it does not change this RemoveWebhookRequest. To change this
	/// RemoveWebhookRequest, pass the changed value to `set_app_name`.
	pub fn get_app_name(&self) -> std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).app_name;
		std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// App name identifying the webhook to remove.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this RemoveWebhookRequest.
	pub fn set_app_name(&self, val: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>) {
		self.inner.write().unwrap().app_name = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this RemoveWebhookRequest: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Response for `lsps5.remove_webhook`.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct RemoveWebhookResponse {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::RemoveWebhookResponse>,
}
impl core::fmt::Debug for RemoveWebhookResponse {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for RemoveWebhookResponse {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl RemoveWebhookResponse {
	/// Constructs a new RemoveWebhookResponse given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::msgs::RemoveWebhookResponse {
		}) }
	}
	/// Constructs a RemoveWebhookResponse with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// Creates a copy of this RemoveWebhookResponse: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Webhook notification methods defined in LSPS5.
#[derive(Clone, uniffi::Enum)]
pub enum WebhookNotificationMethod {
	/// Webhook has been successfully registered.
	LSPS5WebhookRegistered,
	/// Client has payments pending to be received.
	LSPS5PaymentIncoming,
	/// HTLC or time-bound contract is about to expire.
	LSPS5ExpirySoon {
		/// Block height when timeout occurs and the LSP would be forced to close the channel
		timeout: u32,
	},
	/// LSP wants to take back some liquidity.
	LSPS5LiquidityManagementRequest,
	/// Client has onion messages pending.
	LSPS5OnionMessageIncoming,
}
impl WebhookNotificationMethod {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::msgs::WebhookNotificationMethod) -> Self {
		match native {
			lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5WebhookRegistered => WebhookNotificationMethod::LSPS5WebhookRegistered,
			lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5PaymentIncoming => WebhookNotificationMethod::LSPS5PaymentIncoming,
			lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5ExpirySoon { timeout, .. } => WebhookNotificationMethod::LSPS5ExpirySoon {
				timeout: *timeout,
			},
			lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5LiquidityManagementRequest => WebhookNotificationMethod::LSPS5LiquidityManagementRequest,
			lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5OnionMessageIncoming => WebhookNotificationMethod::LSPS5OnionMessageIncoming,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of WebhookNotificationMethod are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps5::msgs::WebhookNotificationMethod {
		match self {
			WebhookNotificationMethod::LSPS5WebhookRegistered => lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5WebhookRegistered,
			WebhookNotificationMethod::LSPS5PaymentIncoming => lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5PaymentIncoming,
			WebhookNotificationMethod::LSPS5ExpirySoon { timeout, } => lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5ExpirySoon {
				timeout: timeout,
			},
			WebhookNotificationMethod::LSPS5LiquidityManagementRequest => lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5LiquidityManagementRequest,
			WebhookNotificationMethod::LSPS5OnionMessageIncoming => lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::LSPS5OnionMessageIncoming,
		}
	}
}

/// Serialize the WebhookNotificationMethod into a byte array which can be read by webhook_notification_method_read
#[uniffi::export]
pub fn webhook_notification_method_write(obj: crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a WebhookNotificationMethod from a byte array, created by webhook_notification_method_write
#[uniffi::export]
pub fn webhook_notification_method_read(ser: Vec<u8>) -> Result<crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod, crate::lightning::ln::msgs::DecodeError> {
	match <lightning_liquidity::lsps5::msgs::WebhookNotificationMethod as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Webhook notification payload.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct WebhookNotification {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::msgs::WebhookNotification>,
}
impl core::fmt::Debug for WebhookNotification {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for WebhookNotification {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl WebhookNotification {
	/// Constructs a new WebhookNotification given each field
	#[uniffi::constructor]
	pub fn new(method_arg: crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod) -> Self {
		Self { inner: std::sync::RwLock::new(lightning_liquidity::lsps5::msgs::WebhookNotification {
			method: method_arg.into_native(),
		}) }
	}
	/// Serialize the WebhookNotification object into a byte array which can be read by WebhookNotification::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a WebhookNotification from a byte array, created by WebhookNotification::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning_liquidity::lsps5::msgs::WebhookNotification as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Notification method with parameters.
	pub fn get_method(&self) -> crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).method;
		crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::from_native(inner_val)
	}
	/// Notification method with parameters.
	pub fn set_method(&self, val: crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod) {
		self.inner.write().unwrap().method = val.into_native();
	}
	/// Creates a copy of this WebhookNotification: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a webhook_registered notification.
	#[uniffi::constructor]
	pub fn webhook_registered() -> Self {
		let mut ret = <lightning_liquidity::lsps5::msgs::WebhookNotification>::webhook_registered();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a payment_incoming notification.
	#[uniffi::constructor]
	pub fn payment_incoming() -> Self {
		let mut ret = <lightning_liquidity::lsps5::msgs::WebhookNotification>::payment_incoming();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create an expiry_soon notification.
	#[uniffi::constructor]
	pub fn expiry_soon(timeout: u32) -> Self {
		let mut ret = <lightning_liquidity::lsps5::msgs::WebhookNotification>::expiry_soon(timeout);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create a liquidity_management_request notification.
	#[uniffi::constructor]
	pub fn liquidity_management_request() -> Self {
		let mut ret = <lightning_liquidity::lsps5::msgs::WebhookNotification>::liquidity_management_request();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Create an onion_message_incoming notification.
	#[uniffi::constructor]
	pub fn onion_message_incoming() -> Self {
		let mut ret = <lightning_liquidity::lsps5::msgs::WebhookNotification>::onion_message_incoming();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Encodes this notification into JSON which can be sent as the body of an HTTP request to
	/// deliver the notification.
	pub fn to_request_body(&self) -> String {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_request_body();
		ret
	}
}

/// An LSPS5 protocol request.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS5Request {
	/// Register or update a webhook.
	SetWebhook(std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::SetWebhookRequest>),
	/// List all registered webhooks.
	ListWebhooks(std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::ListWebhooksRequest>),
	/// Remove a webhook.
	RemoveWebhook(std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::RemoveWebhookRequest>),
}
impl LSPS5Request {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::msgs::LSPS5Request) -> Self {
		match native {
			lightning_liquidity::lsps5::msgs::LSPS5Request::SetWebhook(orig_a, ..) => LSPS5Request::SetWebhook(std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::SetWebhookRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps5::msgs::LSPS5Request::ListWebhooks(orig_a, ..) => LSPS5Request::ListWebhooks(std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::ListWebhooksRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps5::msgs::LSPS5Request::RemoveWebhook(orig_a, ..) => LSPS5Request::RemoveWebhook(std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::RemoveWebhookRequest { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5Request are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps5::msgs::LSPS5Request {
		match self {
			LSPS5Request::SetWebhook(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Request::SetWebhook({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS5Request::ListWebhooks(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Request::ListWebhooks({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS5Request::RemoveWebhook(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Request::RemoveWebhook({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// An LSPS5 protocol response.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS5Response {
	/// Response to [`SetWebhook`](SetWebhookRequest) request.
	SetWebhook(std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::SetWebhookResponse>),
	/// Error response to [`SetWebhook`](SetWebhookRequest) request.
	SetWebhookError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
	/// Response to [`ListWebhooks`](ListWebhooksRequest) request.
	ListWebhooks(std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::ListWebhooksResponse>),
	/// Response to [`RemoveWebhook`](RemoveWebhookRequest) request.
	RemoveWebhook(std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::RemoveWebhookResponse>),
	/// Error response to [`RemoveWebhook`](RemoveWebhookRequest) request.
	RemoveWebhookError(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>),
}
impl LSPS5Response {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::msgs::LSPS5Response) -> Self {
		match native {
			lightning_liquidity::lsps5::msgs::LSPS5Response::SetWebhook(orig_a, ..) => LSPS5Response::SetWebhook(std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::SetWebhookResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps5::msgs::LSPS5Response::SetWebhookError(orig_a, ..) => LSPS5Response::SetWebhookError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps5::msgs::LSPS5Response::ListWebhooks(orig_a, ..) => LSPS5Response::ListWebhooks(std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::ListWebhooksResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps5::msgs::LSPS5Response::RemoveWebhook(orig_a, ..) => LSPS5Response::RemoveWebhook(std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::RemoveWebhookResponse { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning_liquidity::lsps5::msgs::LSPS5Response::RemoveWebhookError(orig_a, ..) => LSPS5Response::RemoveWebhookError(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5Response are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps5::msgs::LSPS5Response {
		match self {
			LSPS5Response::SetWebhook(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Response::SetWebhook({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS5Response::SetWebhookError(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Response::SetWebhookError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS5Response::ListWebhooks(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Response::ListWebhooks({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS5Response::RemoveWebhook(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Response::RemoveWebhook({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			LSPS5Response::RemoveWebhookError(orig_a) => lightning_liquidity::lsps5::msgs::LSPS5Response::RemoveWebhookError({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// An LSPS5 protocol message.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS5Message {
	/// A request variant.
	Request(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps5::msgs::LSPS5Request),
	/// A response variant.
	Response(std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>, crate::lightning_liquidity::lsps5::msgs::LSPS5Response),
}
impl LSPS5Message {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::msgs::LSPS5Message) -> Self {
		match native {
			lightning_liquidity::lsps5::msgs::LSPS5Message::Request(orig_a, orig_b, ..) => LSPS5Message::Request(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps5::msgs::LSPS5Request::from_native(orig_b)),
			lightning_liquidity::lsps5::msgs::LSPS5Message::Response(orig_a, orig_b, ..) => LSPS5Message::Response(std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(orig_a)) }), crate::lightning_liquidity::lsps5::msgs::LSPS5Response::from_native(orig_b)),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5Message are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps5::msgs::LSPS5Message {
		match self {
			LSPS5Message::Request(orig_a, orig_b) => lightning_liquidity::lsps5::msgs::LSPS5Message::Request({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
			LSPS5Message::Response(orig_a, orig_b) => lightning_liquidity::lsps5::msgs::LSPS5Message::Response({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }, orig_b.into_native()),
		}
	}
}

/// Tries to convert a LSPSMessage into a LSPS5Message (the native type's `TryFrom<LSPSMessage>` implementation)
#[uniffi::export]
pub fn lsps5_message_try_from_lsps_message(value: crate::lightning_liquidity::lsps0::ser::LSPSMessage) -> Result<crate::lightning_liquidity::lsps5::msgs::LSPS5Message, crate::UnitError> {
	match <lightning_liquidity::lsps5::msgs::LSPS5Message as core::convert::TryFrom<lightning_liquidity::lsps0::ser::LSPSMessage>>::try_from(value.into_native()) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps5::msgs::LSPS5Message::from_native(&res)),
		Err(()) => Err(crate::UnitError::Unit),
	}
}

/// Maximum allowed length for an `app_name` (in bytes).
///
/// (The native constant `lightning_liquidity::lsps5::msgs::MAX_APP_NAME_LENGTH`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_app_name_length() -> u64 {
	let mut ret = lightning_liquidity::lsps5::msgs::MAX_APP_NAME_LENGTH;
	ret as u64
}

/// Maximum allowed length for a webhook URL (in characters).
///
/// (The native constant `lightning_liquidity::lsps5::msgs::MAX_WEBHOOK_URL_LENGTH`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_webhook_url_length() -> u64 {
	let mut ret = lightning_liquidity::lsps5::msgs::MAX_WEBHOOK_URL_LENGTH;
	ret as u64
}

/// Either the app name or the webhook URL is too long.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_TOO_LONG_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_too_long_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_TOO_LONG_ERROR_CODE;
	ret
}

/// The provided URL could not be parsed.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_URL_PARSE_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_url_parse_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_URL_PARSE_ERROR_CODE;
	ret
}

/// The provided URL is not HTTPS.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_UNSUPPORTED_PROTOCOL_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_unsupported_protocol_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_UNSUPPORTED_PROTOCOL_ERROR_CODE;
	ret
}

/// The client has too many webhooks registered.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_TOO_MANY_WEBHOOKS_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_too_many_webhooks_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_TOO_MANY_WEBHOOKS_ERROR_CODE;
	ret
}

/// The app name was not found.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_APP_NAME_NOT_FOUND_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_app_name_not_found_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_APP_NAME_NOT_FOUND_ERROR_CODE;
	ret
}

/// An unknown error occurred.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_UNKNOWN_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_unknown_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_UNKNOWN_ERROR_CODE;
	ret
}

/// An error occurred during serialization of LSPS5 webhook notification.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_SERIALIZATION_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_serialization_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_SERIALIZATION_ERROR_CODE;
	ret
}

/// A notification was sent too frequently.
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_SLOW_DOWN_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_slow_down_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_SLOW_DOWN_ERROR_CODE;
	ret
}

/// A request was rejected because the client has no prior activity with the LSP (no open channel and no active LSPS1 or LSPS2 flow). The client should first open a channel
///
/// (The native constant `lightning_liquidity::lsps5::msgs::LSPS5_NO_PRIOR_ACTIVITY_ERROR_CODE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn lsps5_no_prior_activity_error_code() -> i32 {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5_NO_PRIOR_ACTIVITY_ERROR_CODE;
	ret
}
