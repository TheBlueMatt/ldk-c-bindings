// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! LSPS5 message formats for webhook registration

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// Maximum allowed length for an `app_name` (in bytes).

#[no_mangle]
pub static MAX_APP_NAME_LENGTH: usize = lightning_liquidity::lsps5::msgs::MAX_APP_NAME_LENGTH;
/// Maximum allowed length for a webhook URL (in characters).

#[no_mangle]
pub static MAX_WEBHOOK_URL_LENGTH: usize = lightning_liquidity::lsps5::msgs::MAX_WEBHOOK_URL_LENGTH;
/// Either the app name or the webhook URL is too long.

#[no_mangle]
pub static LSPS5_TOO_LONG_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_TOO_LONG_ERROR_CODE;
/// The provided URL could not be parsed.

#[no_mangle]
pub static LSPS5_URL_PARSE_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_URL_PARSE_ERROR_CODE;
/// The provided URL is not HTTPS.

#[no_mangle]
pub static LSPS5_UNSUPPORTED_PROTOCOL_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_UNSUPPORTED_PROTOCOL_ERROR_CODE;
/// The client has too many webhooks registered.

#[no_mangle]
pub static LSPS5_TOO_MANY_WEBHOOKS_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_TOO_MANY_WEBHOOKS_ERROR_CODE;
/// The app name was not found.

#[no_mangle]
pub static LSPS5_APP_NAME_NOT_FOUND_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_APP_NAME_NOT_FOUND_ERROR_CODE;
/// An unknown error occurred.

#[no_mangle]
pub static LSPS5_UNKNOWN_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_UNKNOWN_ERROR_CODE;
/// An error occurred during serialization of LSPS5 webhook notification.

#[no_mangle]
pub static LSPS5_SERIALIZATION_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_SERIALIZATION_ERROR_CODE;
/// A notification was sent too frequently.

#[no_mangle]
pub static LSPS5_SLOW_DOWN_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_SLOW_DOWN_ERROR_CODE;
/// A request was rejected because the client has no prior activity with the LSP (no open channel and no active LSPS1 or LSPS2 flow). The client should first open a channel

#[no_mangle]
pub static LSPS5_NO_PRIOR_ACTIVITY_ERROR_CODE: i32 = lightning_liquidity::lsps5::msgs::LSPS5_NO_PRIOR_ACTIVITY_ERROR_CODE;
/// Protocol errors defined in the LSPS5/bLIP-55 specification.
///
/// These errors are sent over JSON-RPC when protocol-level validation fails
/// and correspond directly to error codes defined in the LSPS5 specification.
/// LSPs must use these errors when rejecting client requests.
#[derive(Clone)]
#[must_use]
#[repr(C)]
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
use lightning_liquidity::lsps5::msgs::LSPS5ProtocolError as LSPS5ProtocolErrorImport;
pub(crate) type nativeLSPS5ProtocolError = LSPS5ProtocolErrorImport;

impl LSPS5ProtocolError {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5ProtocolError {
		match self {
			LSPS5ProtocolError::AppNameTooLong => nativeLSPS5ProtocolError::AppNameTooLong,
			LSPS5ProtocolError::WebhookUrlTooLong => nativeLSPS5ProtocolError::WebhookUrlTooLong,
			LSPS5ProtocolError::UrlParse => nativeLSPS5ProtocolError::UrlParse,
			LSPS5ProtocolError::UnsupportedProtocol => nativeLSPS5ProtocolError::UnsupportedProtocol,
			LSPS5ProtocolError::TooManyWebhooks => nativeLSPS5ProtocolError::TooManyWebhooks,
			LSPS5ProtocolError::AppNameNotFound => nativeLSPS5ProtocolError::AppNameNotFound,
			LSPS5ProtocolError::UnknownError => nativeLSPS5ProtocolError::UnknownError,
			LSPS5ProtocolError::SerializationError => nativeLSPS5ProtocolError::SerializationError,
			LSPS5ProtocolError::SlowDownError => nativeLSPS5ProtocolError::SlowDownError,
			LSPS5ProtocolError::NoPriorActivityError => nativeLSPS5ProtocolError::NoPriorActivityError,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5ProtocolError {
		match self {
			LSPS5ProtocolError::AppNameTooLong => nativeLSPS5ProtocolError::AppNameTooLong,
			LSPS5ProtocolError::WebhookUrlTooLong => nativeLSPS5ProtocolError::WebhookUrlTooLong,
			LSPS5ProtocolError::UrlParse => nativeLSPS5ProtocolError::UrlParse,
			LSPS5ProtocolError::UnsupportedProtocol => nativeLSPS5ProtocolError::UnsupportedProtocol,
			LSPS5ProtocolError::TooManyWebhooks => nativeLSPS5ProtocolError::TooManyWebhooks,
			LSPS5ProtocolError::AppNameNotFound => nativeLSPS5ProtocolError::AppNameNotFound,
			LSPS5ProtocolError::UnknownError => nativeLSPS5ProtocolError::UnknownError,
			LSPS5ProtocolError::SerializationError => nativeLSPS5ProtocolError::SerializationError,
			LSPS5ProtocolError::SlowDownError => nativeLSPS5ProtocolError::SlowDownError,
			LSPS5ProtocolError::NoPriorActivityError => nativeLSPS5ProtocolError::NoPriorActivityError,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5ProtocolErrorImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5ProtocolError) };
		match native {
			nativeLSPS5ProtocolError::AppNameTooLong => LSPS5ProtocolError::AppNameTooLong,
			nativeLSPS5ProtocolError::WebhookUrlTooLong => LSPS5ProtocolError::WebhookUrlTooLong,
			nativeLSPS5ProtocolError::UrlParse => LSPS5ProtocolError::UrlParse,
			nativeLSPS5ProtocolError::UnsupportedProtocol => LSPS5ProtocolError::UnsupportedProtocol,
			nativeLSPS5ProtocolError::TooManyWebhooks => LSPS5ProtocolError::TooManyWebhooks,
			nativeLSPS5ProtocolError::AppNameNotFound => LSPS5ProtocolError::AppNameNotFound,
			nativeLSPS5ProtocolError::UnknownError => LSPS5ProtocolError::UnknownError,
			nativeLSPS5ProtocolError::SerializationError => LSPS5ProtocolError::SerializationError,
			nativeLSPS5ProtocolError::SlowDownError => LSPS5ProtocolError::SlowDownError,
			nativeLSPS5ProtocolError::NoPriorActivityError => LSPS5ProtocolError::NoPriorActivityError,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5ProtocolError) -> Self {
		match native {
			nativeLSPS5ProtocolError::AppNameTooLong => LSPS5ProtocolError::AppNameTooLong,
			nativeLSPS5ProtocolError::WebhookUrlTooLong => LSPS5ProtocolError::WebhookUrlTooLong,
			nativeLSPS5ProtocolError::UrlParse => LSPS5ProtocolError::UrlParse,
			nativeLSPS5ProtocolError::UnsupportedProtocol => LSPS5ProtocolError::UnsupportedProtocol,
			nativeLSPS5ProtocolError::TooManyWebhooks => LSPS5ProtocolError::TooManyWebhooks,
			nativeLSPS5ProtocolError::AppNameNotFound => LSPS5ProtocolError::AppNameNotFound,
			nativeLSPS5ProtocolError::UnknownError => LSPS5ProtocolError::UnknownError,
			nativeLSPS5ProtocolError::SerializationError => LSPS5ProtocolError::SerializationError,
			nativeLSPS5ProtocolError::SlowDownError => LSPS5ProtocolError::SlowDownError,
			nativeLSPS5ProtocolError::NoPriorActivityError => LSPS5ProtocolError::NoPriorActivityError,
		}
	}
}
/// Creates a copy of the LSPS5ProtocolError
#[no_mangle]
pub extern "C" fn LSPS5ProtocolError_clone(orig: &LSPS5ProtocolError) -> LSPS5ProtocolError {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ProtocolError_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5ProtocolError)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ProtocolError_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5ProtocolError) };
}
#[no_mangle]
/// Utility method to constructs a new AppNameTooLong-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_app_name_too_long() -> LSPS5ProtocolError {
	LSPS5ProtocolError::AppNameTooLong}
#[no_mangle]
/// Utility method to constructs a new WebhookUrlTooLong-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_webhook_url_too_long() -> LSPS5ProtocolError {
	LSPS5ProtocolError::WebhookUrlTooLong}
#[no_mangle]
/// Utility method to constructs a new UrlParse-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_url_parse() -> LSPS5ProtocolError {
	LSPS5ProtocolError::UrlParse}
#[no_mangle]
/// Utility method to constructs a new UnsupportedProtocol-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_unsupported_protocol() -> LSPS5ProtocolError {
	LSPS5ProtocolError::UnsupportedProtocol}
#[no_mangle]
/// Utility method to constructs a new TooManyWebhooks-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_too_many_webhooks() -> LSPS5ProtocolError {
	LSPS5ProtocolError::TooManyWebhooks}
#[no_mangle]
/// Utility method to constructs a new AppNameNotFound-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_app_name_not_found() -> LSPS5ProtocolError {
	LSPS5ProtocolError::AppNameNotFound}
#[no_mangle]
/// Utility method to constructs a new UnknownError-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_unknown_error() -> LSPS5ProtocolError {
	LSPS5ProtocolError::UnknownError}
#[no_mangle]
/// Utility method to constructs a new SerializationError-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_serialization_error() -> LSPS5ProtocolError {
	LSPS5ProtocolError::SerializationError}
#[no_mangle]
/// Utility method to constructs a new SlowDownError-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_slow_down_error() -> LSPS5ProtocolError {
	LSPS5ProtocolError::SlowDownError}
#[no_mangle]
/// Utility method to constructs a new NoPriorActivityError-variant LSPS5ProtocolError
pub extern "C" fn LSPS5ProtocolError_no_prior_activity_error() -> LSPS5ProtocolError {
	LSPS5ProtocolError::NoPriorActivityError}
/// Get a string which allows debug introspection of a LSPS5ProtocolError object
pub extern "C" fn LSPS5ProtocolError_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError }).into()}
/// Checks if two LSPS5ProtocolErrors contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5ProtocolError_eq(a: &LSPS5ProtocolError, b: &LSPS5ProtocolError) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
/// The error code for the LSPS5 protocol error.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5ProtocolError_code(this_arg: &crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> i32 {
	let mut ret = this_arg.to_native().code();
	ret
}

/// The error message for the LSPS5 protocol error.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5ProtocolError_message(this_arg: &crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> crate::c_types::Str {
	let mut ret = this_arg.to_native().message().clone();
	ret.into()
}

/// Client-side validation and processing errors.
///
/// Unlike LSPS5ProtocolError, these errors are not part of the LSPS5 specification
/// and are meant for internal use in the client implementation. They represent
/// failures when parsing, validating, or processing webhook notifications.
#[derive(Clone)]
#[must_use]
#[repr(C)]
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
use lightning_liquidity::lsps5::msgs::LSPS5ClientError as LSPS5ClientErrorImport;
pub(crate) type nativeLSPS5ClientError = LSPS5ClientErrorImport;

impl LSPS5ClientError {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5ClientError {
		match self {
			LSPS5ClientError::InvalidSignature => nativeLSPS5ClientError::InvalidSignature,
			LSPS5ClientError::ReplayAttack => nativeLSPS5ClientError::ReplayAttack,
			LSPS5ClientError::SerializationError => nativeLSPS5ClientError::SerializationError,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5ClientError {
		match self {
			LSPS5ClientError::InvalidSignature => nativeLSPS5ClientError::InvalidSignature,
			LSPS5ClientError::ReplayAttack => nativeLSPS5ClientError::ReplayAttack,
			LSPS5ClientError::SerializationError => nativeLSPS5ClientError::SerializationError,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5ClientErrorImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5ClientError) };
		match native {
			nativeLSPS5ClientError::InvalidSignature => LSPS5ClientError::InvalidSignature,
			nativeLSPS5ClientError::ReplayAttack => LSPS5ClientError::ReplayAttack,
			nativeLSPS5ClientError::SerializationError => LSPS5ClientError::SerializationError,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5ClientError) -> Self {
		match native {
			nativeLSPS5ClientError::InvalidSignature => LSPS5ClientError::InvalidSignature,
			nativeLSPS5ClientError::ReplayAttack => LSPS5ClientError::ReplayAttack,
			nativeLSPS5ClientError::SerializationError => LSPS5ClientError::SerializationError,
		}
	}
}
/// Creates a copy of the LSPS5ClientError
#[no_mangle]
pub extern "C" fn LSPS5ClientError_clone(orig: &LSPS5ClientError) -> LSPS5ClientError {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ClientError_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5ClientError)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ClientError_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5ClientError) };
}
#[no_mangle]
/// Utility method to constructs a new InvalidSignature-variant LSPS5ClientError
pub extern "C" fn LSPS5ClientError_invalid_signature() -> LSPS5ClientError {
	LSPS5ClientError::InvalidSignature}
#[no_mangle]
/// Utility method to constructs a new ReplayAttack-variant LSPS5ClientError
pub extern "C" fn LSPS5ClientError_replay_attack() -> LSPS5ClientError {
	LSPS5ClientError::ReplayAttack}
#[no_mangle]
/// Utility method to constructs a new SerializationError-variant LSPS5ClientError
pub extern "C" fn LSPS5ClientError_serialization_error() -> LSPS5ClientError {
	LSPS5ClientError::SerializationError}
/// Get a string which allows debug introspection of a LSPS5ClientError object
pub extern "C" fn LSPS5ClientError_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError }).into()}
/// Checks if two LSPS5ClientErrors contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5ClientError_eq(a: &LSPS5ClientError, b: &LSPS5ClientError) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
/// The error code for the client error.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5ClientError_code(this_arg: &crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> i32 {
	let mut ret = this_arg.to_native().code();
	ret
}

/// The error message for the client error.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5ClientError_message(this_arg: &crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> crate::c_types::Str {
	let mut ret = this_arg.to_native().message().clone();
	ret.into()
}

/// Combined error type for LSPS5 client and protocol errors.
///
/// This enum wraps both specification-defined protocol errors and
/// client-side processing errors into a single error type for use
/// throughout the LSPS5 implementation.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum LSPS5Error {
	/// An error defined in the LSPS5 specification.
	///
	/// This represents errors that are part of the formal protocol.
	Protocol(
		crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError),
	/// A client-side processing error.
	///
	/// This represents errors that occur during client-side handling
	/// of notifications or other validation.
	Client(
		crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError),
}
use lightning_liquidity::lsps5::msgs::LSPS5Error as LSPS5ErrorImport;
pub(crate) type nativeLSPS5Error = LSPS5ErrorImport;

impl LSPS5Error {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5Error {
		match self {
			LSPS5Error::Protocol (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Error::Protocol (
					a_nonref.into_native(),
				)
			},
			LSPS5Error::Client (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Error::Client (
					a_nonref.into_native(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5Error {
		match self {
			LSPS5Error::Protocol (mut a, ) => {
				nativeLSPS5Error::Protocol (
					a.into_native(),
				)
			},
			LSPS5Error::Client (mut a, ) => {
				nativeLSPS5Error::Client (
					a.into_native(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5ErrorImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5Error) };
		match native {
			nativeLSPS5Error::Protocol (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Error::Protocol (
					crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::native_into(a_nonref),
				)
			},
			nativeLSPS5Error::Client (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Error::Client (
					crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError::native_into(a_nonref),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5Error) -> Self {
		match native {
			nativeLSPS5Error::Protocol (mut a, ) => {
				LSPS5Error::Protocol (
					crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::native_into(a),
				)
			},
			nativeLSPS5Error::Client (mut a, ) => {
				LSPS5Error::Client (
					crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError::native_into(a),
				)
			},
		}
	}
}
/// Frees any resources used by the LSPS5Error
#[no_mangle]
pub extern "C" fn LSPS5Error_free(this_ptr: LSPS5Error) { }
/// Creates a copy of the LSPS5Error
#[no_mangle]
pub extern "C" fn LSPS5Error_clone(orig: &LSPS5Error) -> LSPS5Error {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Error_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5Error)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Error_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5Error) };
}
#[no_mangle]
/// Utility method to constructs a new Protocol-variant LSPS5Error
pub extern "C" fn LSPS5Error_protocol(a: crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> LSPS5Error {
	LSPS5Error::Protocol(a, )
}
#[no_mangle]
/// Utility method to constructs a new Client-variant LSPS5Error
pub extern "C" fn LSPS5Error_client(a: crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> LSPS5Error {
	LSPS5Error::Client(a, )
}
/// Get a string which allows debug introspection of a LSPS5Error object
pub extern "C" fn LSPS5Error_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5Error }).into()}
/// Checks if two LSPS5Errors contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5Error_eq(a: &LSPS5Error, b: &LSPS5Error) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
#[no_mangle]
/// Build a LSPS5Error from a LSPS5ProtocolError
pub extern "C" fn LSPS5Error_from_LSPS5ProtocolError(f: crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> crate::lightning_liquidity::lsps5::msgs::LSPS5Error {
	let from_obj = f.into_native();
	crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into((lightning_liquidity::lsps5::msgs::LSPS5Error::from(from_obj)))
}
#[no_mangle]
/// Build a LSPS5Error from a LSPS5ClientError
pub extern "C" fn LSPS5Error_from_LSPS5ClientError(f: crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError) -> crate::lightning_liquidity::lsps5::msgs::LSPS5Error {
	let from_obj = f.into_native();
	crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into((lightning_liquidity::lsps5::msgs::LSPS5Error::from(from_obj)))
}
#[no_mangle]
/// Build a LSPS5Error from a LSPSResponseError
pub extern "C" fn LSPS5Error_from_LSPSResponseError(f: crate::lightning_liquidity::lsps0::ser::LSPSResponseError) -> crate::lightning_liquidity::lsps5::msgs::LSPS5Error {
	let from_obj = *unsafe { Box::from_raw(f.take_inner()) };
	crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into((lightning_liquidity::lsps5::msgs::LSPS5Error::from(from_obj)))
}
#[no_mangle]
/// Build a LSPS5ProtocolError from a LSPSResponseError
pub extern "C" fn LSPS5ProtocolError_from_LSPSResponseError(f: crate::lightning_liquidity::lsps0::ser::LSPSResponseError) -> crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError {
	let from_obj = *unsafe { Box::from_raw(f.take_inner()) };
	crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::native_into((lightning_liquidity::lsps5::msgs::LSPS5ProtocolError::from(from_obj)))
}
#[no_mangle]
/// Build a LSPSResponseError from a LSPS5ProtocolError
pub extern "C" fn LSPSResponseError_from_LSPS5ProtocolError(f: crate::lightning_liquidity::lsps5::msgs::LSPS5ProtocolError) -> crate::lightning_liquidity::lsps0::ser::LSPSResponseError {
	let from_obj = f.into_native();
	crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: ObjOps::heap_alloc((lightning_liquidity::lsps0::ser::LSPSResponseError::from(from_obj))), is_owned: true }
}
#[no_mangle]
/// Build a LSPSResponseError from a LSPS5Error
pub extern "C" fn LSPSResponseError_from_LSPS5Error(f: crate::lightning_liquidity::lsps5::msgs::LSPS5Error) -> crate::lightning_liquidity::lsps0::ser::LSPSResponseError {
	let from_obj = f.into_native();
	crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: ObjOps::heap_alloc((lightning_liquidity::lsps0::ser::LSPSResponseError::from(from_obj))), is_owned: true }
}

use lightning_liquidity::lsps5::msgs::LSPS5AppName as nativeLSPS5AppNameImport;
pub(crate) type nativeLSPS5AppName = nativeLSPS5AppNameImport;

/// App name for LSPS5 webhooks.
#[must_use]
#[repr(C)]
pub struct LSPS5AppName {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPS5AppName,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPS5AppName {
	type Target = nativeLSPS5AppName;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPS5AppName { }
unsafe impl core::marker::Sync for LSPS5AppName { }
impl Drop for LSPS5AppName {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPS5AppName>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPS5AppName, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPS5AppName_free(this_obj: LSPS5AppName) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5AppName_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPS5AppName) };
}
#[allow(unused)]
impl LSPS5AppName {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPS5AppName {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPS5AppName {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPS5AppName {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a LSPS5AppName object
pub extern "C" fn LSPS5AppName_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5AppName }).into()}
impl Clone for LSPS5AppName {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLSPS5AppName>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5AppName_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLSPS5AppName) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LSPS5AppName
pub extern "C" fn LSPS5AppName_clone(orig: &LSPS5AppName) -> LSPS5AppName {
	Clone::clone(orig)
}
/// Checks if two LSPS5AppNames contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn LSPS5AppName_eq(a: &LSPS5AppName, b: &LSPS5AppName) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// Generates a non-cryptographic 64-bit hash of the LSPS5AppName.
#[no_mangle]
pub extern "C" fn LSPS5AppName_hash(o: &LSPS5AppName) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
#[no_mangle]
/// Serialize the LSPS5AppName object into a byte array which can be read by LSPS5AppName_read
pub extern "C" fn LSPS5AppName_write(obj: &crate::lightning_liquidity::lsps5::msgs::LSPS5AppName) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn LSPS5AppName_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning_liquidity::lsps5::msgs::nativeLSPS5AppName) })
}
#[no_mangle]
/// Read a LSPS5AppName from a byte array, created by LSPS5AppName_write
pub extern "C" fn LSPS5AppName_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_LSPS5AppNameDecodeErrorZ {
	let res: Result<lightning_liquidity::lsps5::msgs::LSPS5AppName, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// Create a new LSPS5 app name.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5AppName_new(mut app_name: crate::c_types::Str) -> crate::c_types::derived::CResult_LSPS5AppNameLSPS5ErrorZ {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5AppName::new(app_name.into_string());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(e) }).into() };
	local_ret
}

/// Create a new LSPS5 app name from a regular String.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5AppName_from_string(mut app_name: crate::c_types::Str) -> crate::c_types::derived::CResult_LSPS5AppNameLSPS5ErrorZ {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5AppName::from_string(app_name.into_string());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(e) }).into() };
	local_ret
}

/// Get the app name as a string.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5AppName_as_str(this_arg: &crate::lightning_liquidity::lsps5::msgs::LSPS5AppName) -> crate::c_types::Str {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.as_str();
	ret.into()
}

#[no_mangle]
/// Get the string representation of a LSPS5AppName object
pub extern "C" fn LSPS5AppName_to_str(o: &crate::lightning_liquidity::lsps5::msgs::LSPS5AppName) -> Str {
	alloc::format!("{}", o.get_native_ref()).into()
}
#[no_mangle]
/// Build a String from a LSPS5AppName
pub extern "C" fn String_from_LSPS5AppName(f: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName) -> crate::alloc::string::String {
	let from_obj = *unsafe { Box::from_raw(f.take_inner()) };
	(alloc::string::String::from(from_obj)).into()
}

use lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl as nativeLSPS5WebhookUrlImport;
pub(crate) type nativeLSPS5WebhookUrl = nativeLSPS5WebhookUrlImport;

/// URL for LSPS5 webhooks.
#[must_use]
#[repr(C)]
pub struct LSPS5WebhookUrl {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeLSPS5WebhookUrl,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for LSPS5WebhookUrl {
	type Target = nativeLSPS5WebhookUrl;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for LSPS5WebhookUrl { }
unsafe impl core::marker::Sync for LSPS5WebhookUrl { }
impl Drop for LSPS5WebhookUrl {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeLSPS5WebhookUrl>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the LSPS5WebhookUrl, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn LSPS5WebhookUrl_free(this_obj: LSPS5WebhookUrl) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5WebhookUrl_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeLSPS5WebhookUrl) };
}
#[allow(unused)]
impl LSPS5WebhookUrl {
	pub(crate) fn get_native_ref(&self) -> &'static nativeLSPS5WebhookUrl {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeLSPS5WebhookUrl {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeLSPS5WebhookUrl {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a LSPS5WebhookUrl object
pub extern "C" fn LSPS5WebhookUrl_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl }).into()}
impl Clone for LSPS5WebhookUrl {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeLSPS5WebhookUrl>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5WebhookUrl_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeLSPS5WebhookUrl) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the LSPS5WebhookUrl
pub extern "C" fn LSPS5WebhookUrl_clone(orig: &LSPS5WebhookUrl) -> LSPS5WebhookUrl {
	Clone::clone(orig)
}
/// Checks if two LSPS5WebhookUrls contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn LSPS5WebhookUrl_eq(a: &LSPS5WebhookUrl, b: &LSPS5WebhookUrl) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// Generates a non-cryptographic 64-bit hash of the LSPS5WebhookUrl.
#[no_mangle]
pub extern "C" fn LSPS5WebhookUrl_hash(o: &LSPS5WebhookUrl) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Create a new LSPS5 webhook URL.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5WebhookUrl_new(mut url: crate::c_types::Str) -> crate::c_types::derived::CResult_LSPS5WebhookUrlLSPS5ErrorZ {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl::new(url.into_string());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(e) }).into() };
	local_ret
}

/// Create a new LSPS5 webhook URL from a regular String.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5WebhookUrl_from_string(mut url: crate::c_types::Str) -> crate::c_types::derived::CResult_LSPS5WebhookUrlLSPS5ErrorZ {
	let mut ret = lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl::from_string(url.into_string());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(e) }).into() };
	local_ret
}

/// Get the webhook URL as a string.
#[must_use]
#[no_mangle]
pub extern "C" fn LSPS5WebhookUrl_as_str(this_arg: &crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl) -> crate::c_types::Str {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.as_str();
	ret.into()
}

#[no_mangle]
/// Get the string representation of a LSPS5WebhookUrl object
pub extern "C" fn LSPS5WebhookUrl_to_str(o: &crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl) -> Str {
	alloc::format!("{}", o.get_native_ref()).into()
}
#[no_mangle]
/// Build a String from a LSPS5WebhookUrl
pub extern "C" fn String_from_LSPS5WebhookUrl(f: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl) -> crate::alloc::string::String {
	let from_obj = *unsafe { Box::from_raw(f.take_inner()) };
	(alloc::string::String::from(from_obj)).into()
}
#[no_mangle]
/// Serialize the LSPS5WebhookUrl object into a byte array which can be read by LSPS5WebhookUrl_read
pub extern "C" fn LSPS5WebhookUrl_write(obj: &crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn LSPS5WebhookUrl_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning_liquidity::lsps5::msgs::nativeLSPS5WebhookUrl) })
}
#[no_mangle]
/// Read a LSPS5WebhookUrl from a byte array, created by LSPS5WebhookUrl_write
pub extern "C" fn LSPS5WebhookUrl_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_LSPS5WebhookUrlDecodeErrorZ {
	let res: Result<lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}

use lightning_liquidity::lsps5::msgs::SetWebhookRequest as nativeSetWebhookRequestImport;
pub(crate) type nativeSetWebhookRequest = nativeSetWebhookRequestImport;

/// Parameters for `lsps5.set_webhook` request.
#[must_use]
#[repr(C)]
pub struct SetWebhookRequest {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeSetWebhookRequest,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for SetWebhookRequest {
	type Target = nativeSetWebhookRequest;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for SetWebhookRequest { }
unsafe impl core::marker::Sync for SetWebhookRequest { }
impl Drop for SetWebhookRequest {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeSetWebhookRequest>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the SetWebhookRequest, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn SetWebhookRequest_free(this_obj: SetWebhookRequest) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SetWebhookRequest_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeSetWebhookRequest) };
}
#[allow(unused)]
impl SetWebhookRequest {
	pub(crate) fn get_native_ref(&self) -> &'static nativeSetWebhookRequest {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeSetWebhookRequest {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeSetWebhookRequest {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Human-readable name for the webhook.
#[no_mangle]
pub extern "C" fn SetWebhookRequest_get_app_name(this_ptr: &SetWebhookRequest) -> crate::lightning_liquidity::lsps5::msgs::LSPS5AppName {
	let mut inner_val = &mut SetWebhookRequest::get_native_mut_ref(this_ptr).app_name;
	crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: unsafe { ObjOps::nonnull_ptr_to_inner((inner_val as *const lightning_liquidity::lsps5::msgs::LSPS5AppName<>) as *mut _) }, is_owned: false }
}
/// Human-readable name for the webhook.
#[no_mangle]
pub extern "C" fn SetWebhookRequest_set_app_name(this_ptr: &mut SetWebhookRequest, mut val: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.app_name = *unsafe { Box::from_raw(val.take_inner()) };
}
/// URL of the webhook.
#[no_mangle]
pub extern "C" fn SetWebhookRequest_get_webhook(this_ptr: &SetWebhookRequest) -> crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl {
	let mut inner_val = &mut SetWebhookRequest::get_native_mut_ref(this_ptr).webhook;
	crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: unsafe { ObjOps::nonnull_ptr_to_inner((inner_val as *const lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl<>) as *mut _) }, is_owned: false }
}
/// URL of the webhook.
#[no_mangle]
pub extern "C" fn SetWebhookRequest_set_webhook(this_ptr: &mut SetWebhookRequest, mut val: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.webhook = *unsafe { Box::from_raw(val.take_inner()) };
}
/// Constructs a new SetWebhookRequest given each field
#[must_use]
#[no_mangle]
pub extern "C" fn SetWebhookRequest_new(mut app_name_arg: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName, mut webhook_arg: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl) -> SetWebhookRequest {
	SetWebhookRequest { inner: ObjOps::heap_alloc(nativeSetWebhookRequest {
		app_name: *unsafe { Box::from_raw(app_name_arg.take_inner()) },
		webhook: *unsafe { Box::from_raw(webhook_arg.take_inner()) },
	}), is_owned: true }
}
/// Get a string which allows debug introspection of a SetWebhookRequest object
pub extern "C" fn SetWebhookRequest_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::SetWebhookRequest }).into()}
impl Clone for SetWebhookRequest {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeSetWebhookRequest>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SetWebhookRequest_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeSetWebhookRequest) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the SetWebhookRequest
pub extern "C" fn SetWebhookRequest_clone(orig: &SetWebhookRequest) -> SetWebhookRequest {
	Clone::clone(orig)
}
/// Checks if two SetWebhookRequests contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn SetWebhookRequest_eq(a: &SetWebhookRequest, b: &SetWebhookRequest) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning_liquidity::lsps5::msgs::SetWebhookResponse as nativeSetWebhookResponseImport;
pub(crate) type nativeSetWebhookResponse = nativeSetWebhookResponseImport;

/// Response for `lsps5.set_webhook`.
#[must_use]
#[repr(C)]
pub struct SetWebhookResponse {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeSetWebhookResponse,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for SetWebhookResponse {
	type Target = nativeSetWebhookResponse;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for SetWebhookResponse { }
unsafe impl core::marker::Sync for SetWebhookResponse { }
impl Drop for SetWebhookResponse {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeSetWebhookResponse>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the SetWebhookResponse, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_free(this_obj: SetWebhookResponse) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SetWebhookResponse_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeSetWebhookResponse) };
}
#[allow(unused)]
impl SetWebhookResponse {
	pub(crate) fn get_native_ref(&self) -> &'static nativeSetWebhookResponse {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeSetWebhookResponse {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeSetWebhookResponse {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Current number of webhooks registered for this client.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_get_num_webhooks(this_ptr: &SetWebhookResponse) -> u32 {
	let mut inner_val = &mut SetWebhookResponse::get_native_mut_ref(this_ptr).num_webhooks;
	*inner_val
}
/// Current number of webhooks registered for this client.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_set_num_webhooks(this_ptr: &mut SetWebhookResponse, mut val: u32) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.num_webhooks = val;
}
/// Maximum number of webhooks allowed by LSP.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_get_max_webhooks(this_ptr: &SetWebhookResponse) -> u32 {
	let mut inner_val = &mut SetWebhookResponse::get_native_mut_ref(this_ptr).max_webhooks;
	*inner_val
}
/// Maximum number of webhooks allowed by LSP.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_set_max_webhooks(this_ptr: &mut SetWebhookResponse, mut val: u32) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.max_webhooks = val;
}
/// Whether this is an unchanged registration.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_get_no_change(this_ptr: &SetWebhookResponse) -> bool {
	let mut inner_val = &mut SetWebhookResponse::get_native_mut_ref(this_ptr).no_change;
	*inner_val
}
/// Whether this is an unchanged registration.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_set_no_change(this_ptr: &mut SetWebhookResponse, mut val: bool) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.no_change = val;
}
/// Constructs a new SetWebhookResponse given each field
#[must_use]
#[no_mangle]
pub extern "C" fn SetWebhookResponse_new(mut num_webhooks_arg: u32, mut max_webhooks_arg: u32, mut no_change_arg: bool) -> SetWebhookResponse {
	SetWebhookResponse { inner: ObjOps::heap_alloc(nativeSetWebhookResponse {
		num_webhooks: num_webhooks_arg,
		max_webhooks: max_webhooks_arg,
		no_change: no_change_arg,
	}), is_owned: true }
}
/// Get a string which allows debug introspection of a SetWebhookResponse object
pub extern "C" fn SetWebhookResponse_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::SetWebhookResponse }).into()}
impl Clone for SetWebhookResponse {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeSetWebhookResponse>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SetWebhookResponse_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeSetWebhookResponse) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the SetWebhookResponse
pub extern "C" fn SetWebhookResponse_clone(orig: &SetWebhookResponse) -> SetWebhookResponse {
	Clone::clone(orig)
}
/// Checks if two SetWebhookResponses contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn SetWebhookResponse_eq(a: &SetWebhookResponse, b: &SetWebhookResponse) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning_liquidity::lsps5::msgs::ListWebhooksRequest as nativeListWebhooksRequestImport;
pub(crate) type nativeListWebhooksRequest = nativeListWebhooksRequestImport;

/// Parameters for `lsps5.list_webhooks` request.
#[must_use]
#[repr(C)]
pub struct ListWebhooksRequest {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeListWebhooksRequest,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for ListWebhooksRequest {
	type Target = nativeListWebhooksRequest;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for ListWebhooksRequest { }
unsafe impl core::marker::Sync for ListWebhooksRequest { }
impl Drop for ListWebhooksRequest {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeListWebhooksRequest>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the ListWebhooksRequest, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn ListWebhooksRequest_free(this_obj: ListWebhooksRequest) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ListWebhooksRequest_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeListWebhooksRequest) };
}
#[allow(unused)]
impl ListWebhooksRequest {
	pub(crate) fn get_native_ref(&self) -> &'static nativeListWebhooksRequest {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeListWebhooksRequest {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeListWebhooksRequest {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Constructs a new ListWebhooksRequest given each field
#[must_use]
#[no_mangle]
pub extern "C" fn ListWebhooksRequest_new() -> ListWebhooksRequest {
	ListWebhooksRequest { inner: ObjOps::heap_alloc(nativeListWebhooksRequest {
	}), is_owned: true }
}
/// Get a string which allows debug introspection of a ListWebhooksRequest object
pub extern "C" fn ListWebhooksRequest_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::ListWebhooksRequest }).into()}
impl Clone for ListWebhooksRequest {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeListWebhooksRequest>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ListWebhooksRequest_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeListWebhooksRequest) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the ListWebhooksRequest
pub extern "C" fn ListWebhooksRequest_clone(orig: &ListWebhooksRequest) -> ListWebhooksRequest {
	Clone::clone(orig)
}
/// Checks if two ListWebhooksRequests contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn ListWebhooksRequest_eq(a: &ListWebhooksRequest, b: &ListWebhooksRequest) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning_liquidity::lsps5::msgs::ListWebhooksResponse as nativeListWebhooksResponseImport;
pub(crate) type nativeListWebhooksResponse = nativeListWebhooksResponseImport;

/// Response for `lsps5.list_webhooks`.
#[must_use]
#[repr(C)]
pub struct ListWebhooksResponse {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeListWebhooksResponse,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for ListWebhooksResponse {
	type Target = nativeListWebhooksResponse;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for ListWebhooksResponse { }
unsafe impl core::marker::Sync for ListWebhooksResponse { }
impl Drop for ListWebhooksResponse {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeListWebhooksResponse>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the ListWebhooksResponse, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn ListWebhooksResponse_free(this_obj: ListWebhooksResponse) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ListWebhooksResponse_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeListWebhooksResponse) };
}
#[allow(unused)]
impl ListWebhooksResponse {
	pub(crate) fn get_native_ref(&self) -> &'static nativeListWebhooksResponse {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeListWebhooksResponse {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeListWebhooksResponse {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// List of app_names with registered webhooks.
#[no_mangle]
pub extern "C" fn ListWebhooksResponse_get_app_names(this_ptr: &ListWebhooksResponse) -> crate::c_types::derived::CVec_LSPS5AppNameZ {
	let mut inner_val = &mut ListWebhooksResponse::get_native_mut_ref(this_ptr).app_names;
	let mut local_inner_val = Vec::new(); for item in inner_val.iter() { local_inner_val.push( { crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: unsafe { ObjOps::nonnull_ptr_to_inner((item as *const lightning_liquidity::lsps5::msgs::LSPS5AppName<>) as *mut _) }, is_owned: false } }); };
	local_inner_val.into()
}
/// List of app_names with registered webhooks.
#[no_mangle]
pub extern "C" fn ListWebhooksResponse_set_app_names(this_ptr: &mut ListWebhooksResponse, mut val: crate::c_types::derived::CVec_LSPS5AppNameZ) {
	let mut local_val = Vec::new(); for mut item in val.into_rust().drain(..) { local_val.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.app_names = local_val;
}
/// Maximum number of webhooks allowed by LSP.
#[no_mangle]
pub extern "C" fn ListWebhooksResponse_get_max_webhooks(this_ptr: &ListWebhooksResponse) -> u32 {
	let mut inner_val = &mut ListWebhooksResponse::get_native_mut_ref(this_ptr).max_webhooks;
	*inner_val
}
/// Maximum number of webhooks allowed by LSP.
#[no_mangle]
pub extern "C" fn ListWebhooksResponse_set_max_webhooks(this_ptr: &mut ListWebhooksResponse, mut val: u32) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.max_webhooks = val;
}
/// Constructs a new ListWebhooksResponse given each field
#[must_use]
#[no_mangle]
pub extern "C" fn ListWebhooksResponse_new(mut app_names_arg: crate::c_types::derived::CVec_LSPS5AppNameZ, mut max_webhooks_arg: u32) -> ListWebhooksResponse {
	let mut local_app_names_arg = Vec::new(); for mut item in app_names_arg.into_rust().drain(..) { local_app_names_arg.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	ListWebhooksResponse { inner: ObjOps::heap_alloc(nativeListWebhooksResponse {
		app_names: local_app_names_arg,
		max_webhooks: max_webhooks_arg,
	}), is_owned: true }
}
/// Get a string which allows debug introspection of a ListWebhooksResponse object
pub extern "C" fn ListWebhooksResponse_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::ListWebhooksResponse }).into()}
impl Clone for ListWebhooksResponse {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeListWebhooksResponse>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ListWebhooksResponse_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeListWebhooksResponse) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the ListWebhooksResponse
pub extern "C" fn ListWebhooksResponse_clone(orig: &ListWebhooksResponse) -> ListWebhooksResponse {
	Clone::clone(orig)
}
/// Checks if two ListWebhooksResponses contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn ListWebhooksResponse_eq(a: &ListWebhooksResponse, b: &ListWebhooksResponse) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning_liquidity::lsps5::msgs::RemoveWebhookRequest as nativeRemoveWebhookRequestImport;
pub(crate) type nativeRemoveWebhookRequest = nativeRemoveWebhookRequestImport;

/// Parameters for `lsps5.remove_webhook` request.
#[must_use]
#[repr(C)]
pub struct RemoveWebhookRequest {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeRemoveWebhookRequest,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for RemoveWebhookRequest {
	type Target = nativeRemoveWebhookRequest;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for RemoveWebhookRequest { }
unsafe impl core::marker::Sync for RemoveWebhookRequest { }
impl Drop for RemoveWebhookRequest {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeRemoveWebhookRequest>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the RemoveWebhookRequest, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn RemoveWebhookRequest_free(this_obj: RemoveWebhookRequest) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn RemoveWebhookRequest_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeRemoveWebhookRequest) };
}
#[allow(unused)]
impl RemoveWebhookRequest {
	pub(crate) fn get_native_ref(&self) -> &'static nativeRemoveWebhookRequest {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeRemoveWebhookRequest {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeRemoveWebhookRequest {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// App name identifying the webhook to remove.
#[no_mangle]
pub extern "C" fn RemoveWebhookRequest_get_app_name(this_ptr: &RemoveWebhookRequest) -> crate::lightning_liquidity::lsps5::msgs::LSPS5AppName {
	let mut inner_val = &mut RemoveWebhookRequest::get_native_mut_ref(this_ptr).app_name;
	crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: unsafe { ObjOps::nonnull_ptr_to_inner((inner_val as *const lightning_liquidity::lsps5::msgs::LSPS5AppName<>) as *mut _) }, is_owned: false }
}
/// App name identifying the webhook to remove.
#[no_mangle]
pub extern "C" fn RemoveWebhookRequest_set_app_name(this_ptr: &mut RemoveWebhookRequest, mut val: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.app_name = *unsafe { Box::from_raw(val.take_inner()) };
}
/// Constructs a new RemoveWebhookRequest given each field
#[must_use]
#[no_mangle]
pub extern "C" fn RemoveWebhookRequest_new(mut app_name_arg: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName) -> RemoveWebhookRequest {
	RemoveWebhookRequest { inner: ObjOps::heap_alloc(nativeRemoveWebhookRequest {
		app_name: *unsafe { Box::from_raw(app_name_arg.take_inner()) },
	}), is_owned: true }
}
/// Get a string which allows debug introspection of a RemoveWebhookRequest object
pub extern "C" fn RemoveWebhookRequest_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::RemoveWebhookRequest }).into()}
impl Clone for RemoveWebhookRequest {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeRemoveWebhookRequest>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn RemoveWebhookRequest_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeRemoveWebhookRequest) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the RemoveWebhookRequest
pub extern "C" fn RemoveWebhookRequest_clone(orig: &RemoveWebhookRequest) -> RemoveWebhookRequest {
	Clone::clone(orig)
}
/// Checks if two RemoveWebhookRequests contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn RemoveWebhookRequest_eq(a: &RemoveWebhookRequest, b: &RemoveWebhookRequest) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning_liquidity::lsps5::msgs::RemoveWebhookResponse as nativeRemoveWebhookResponseImport;
pub(crate) type nativeRemoveWebhookResponse = nativeRemoveWebhookResponseImport;

/// Response for `lsps5.remove_webhook`.
#[must_use]
#[repr(C)]
pub struct RemoveWebhookResponse {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeRemoveWebhookResponse,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for RemoveWebhookResponse {
	type Target = nativeRemoveWebhookResponse;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for RemoveWebhookResponse { }
unsafe impl core::marker::Sync for RemoveWebhookResponse { }
impl Drop for RemoveWebhookResponse {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeRemoveWebhookResponse>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the RemoveWebhookResponse, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn RemoveWebhookResponse_free(this_obj: RemoveWebhookResponse) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn RemoveWebhookResponse_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeRemoveWebhookResponse) };
}
#[allow(unused)]
impl RemoveWebhookResponse {
	pub(crate) fn get_native_ref(&self) -> &'static nativeRemoveWebhookResponse {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeRemoveWebhookResponse {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeRemoveWebhookResponse {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Constructs a new RemoveWebhookResponse given each field
#[must_use]
#[no_mangle]
pub extern "C" fn RemoveWebhookResponse_new() -> RemoveWebhookResponse {
	RemoveWebhookResponse { inner: ObjOps::heap_alloc(nativeRemoveWebhookResponse {
	}), is_owned: true }
}
/// Get a string which allows debug introspection of a RemoveWebhookResponse object
pub extern "C" fn RemoveWebhookResponse_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::RemoveWebhookResponse }).into()}
impl Clone for RemoveWebhookResponse {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeRemoveWebhookResponse>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn RemoveWebhookResponse_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeRemoveWebhookResponse) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the RemoveWebhookResponse
pub extern "C" fn RemoveWebhookResponse_clone(orig: &RemoveWebhookResponse) -> RemoveWebhookResponse {
	Clone::clone(orig)
}
/// Checks if two RemoveWebhookResponses contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn RemoveWebhookResponse_eq(a: &RemoveWebhookResponse, b: &RemoveWebhookResponse) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// Webhook notification methods defined in LSPS5.
#[derive(Clone)]
#[must_use]
#[repr(C)]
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
use lightning_liquidity::lsps5::msgs::WebhookNotificationMethod as WebhookNotificationMethodImport;
pub(crate) type nativeWebhookNotificationMethod = WebhookNotificationMethodImport;

impl WebhookNotificationMethod {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeWebhookNotificationMethod {
		match self {
			WebhookNotificationMethod::LSPS5WebhookRegistered => nativeWebhookNotificationMethod::LSPS5WebhookRegistered,
			WebhookNotificationMethod::LSPS5PaymentIncoming => nativeWebhookNotificationMethod::LSPS5PaymentIncoming,
			WebhookNotificationMethod::LSPS5ExpirySoon {ref timeout, } => {
				let mut timeout_nonref = Clone::clone(timeout);
				nativeWebhookNotificationMethod::LSPS5ExpirySoon {
					timeout: timeout_nonref,
				}
			},
			WebhookNotificationMethod::LSPS5LiquidityManagementRequest => nativeWebhookNotificationMethod::LSPS5LiquidityManagementRequest,
			WebhookNotificationMethod::LSPS5OnionMessageIncoming => nativeWebhookNotificationMethod::LSPS5OnionMessageIncoming,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeWebhookNotificationMethod {
		match self {
			WebhookNotificationMethod::LSPS5WebhookRegistered => nativeWebhookNotificationMethod::LSPS5WebhookRegistered,
			WebhookNotificationMethod::LSPS5PaymentIncoming => nativeWebhookNotificationMethod::LSPS5PaymentIncoming,
			WebhookNotificationMethod::LSPS5ExpirySoon {mut timeout, } => {
				nativeWebhookNotificationMethod::LSPS5ExpirySoon {
					timeout: timeout,
				}
			},
			WebhookNotificationMethod::LSPS5LiquidityManagementRequest => nativeWebhookNotificationMethod::LSPS5LiquidityManagementRequest,
			WebhookNotificationMethod::LSPS5OnionMessageIncoming => nativeWebhookNotificationMethod::LSPS5OnionMessageIncoming,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &WebhookNotificationMethodImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeWebhookNotificationMethod) };
		match native {
			nativeWebhookNotificationMethod::LSPS5WebhookRegistered => WebhookNotificationMethod::LSPS5WebhookRegistered,
			nativeWebhookNotificationMethod::LSPS5PaymentIncoming => WebhookNotificationMethod::LSPS5PaymentIncoming,
			nativeWebhookNotificationMethod::LSPS5ExpirySoon {ref timeout, } => {
				let mut timeout_nonref = Clone::clone(timeout);
				WebhookNotificationMethod::LSPS5ExpirySoon {
					timeout: timeout_nonref,
				}
			},
			nativeWebhookNotificationMethod::LSPS5LiquidityManagementRequest => WebhookNotificationMethod::LSPS5LiquidityManagementRequest,
			nativeWebhookNotificationMethod::LSPS5OnionMessageIncoming => WebhookNotificationMethod::LSPS5OnionMessageIncoming,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeWebhookNotificationMethod) -> Self {
		match native {
			nativeWebhookNotificationMethod::LSPS5WebhookRegistered => WebhookNotificationMethod::LSPS5WebhookRegistered,
			nativeWebhookNotificationMethod::LSPS5PaymentIncoming => WebhookNotificationMethod::LSPS5PaymentIncoming,
			nativeWebhookNotificationMethod::LSPS5ExpirySoon {mut timeout, } => {
				WebhookNotificationMethod::LSPS5ExpirySoon {
					timeout: timeout,
				}
			},
			nativeWebhookNotificationMethod::LSPS5LiquidityManagementRequest => WebhookNotificationMethod::LSPS5LiquidityManagementRequest,
			nativeWebhookNotificationMethod::LSPS5OnionMessageIncoming => WebhookNotificationMethod::LSPS5OnionMessageIncoming,
		}
	}
}
/// Frees any resources used by the WebhookNotificationMethod
#[no_mangle]
pub extern "C" fn WebhookNotificationMethod_free(this_ptr: WebhookNotificationMethod) { }
/// Creates a copy of the WebhookNotificationMethod
#[no_mangle]
pub extern "C" fn WebhookNotificationMethod_clone(orig: &WebhookNotificationMethod) -> WebhookNotificationMethod {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn WebhookNotificationMethod_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const WebhookNotificationMethod)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn WebhookNotificationMethod_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut WebhookNotificationMethod) };
}
#[no_mangle]
/// Utility method to constructs a new LSPS5WebhookRegistered-variant WebhookNotificationMethod
pub extern "C" fn WebhookNotificationMethod_lsps5_webhook_registered() -> WebhookNotificationMethod {
	WebhookNotificationMethod::LSPS5WebhookRegistered}
#[no_mangle]
/// Utility method to constructs a new LSPS5PaymentIncoming-variant WebhookNotificationMethod
pub extern "C" fn WebhookNotificationMethod_lsps5_payment_incoming() -> WebhookNotificationMethod {
	WebhookNotificationMethod::LSPS5PaymentIncoming}
#[no_mangle]
/// Utility method to constructs a new LSPS5ExpirySoon-variant WebhookNotificationMethod
pub extern "C" fn WebhookNotificationMethod_lsps5_expiry_soon(timeout: u32) -> WebhookNotificationMethod {
	WebhookNotificationMethod::LSPS5ExpirySoon {
		timeout,
	}
}
#[no_mangle]
/// Utility method to constructs a new LSPS5LiquidityManagementRequest-variant WebhookNotificationMethod
pub extern "C" fn WebhookNotificationMethod_lsps5_liquidity_management_request() -> WebhookNotificationMethod {
	WebhookNotificationMethod::LSPS5LiquidityManagementRequest}
#[no_mangle]
/// Utility method to constructs a new LSPS5OnionMessageIncoming-variant WebhookNotificationMethod
pub extern "C" fn WebhookNotificationMethod_lsps5_onion_message_incoming() -> WebhookNotificationMethod {
	WebhookNotificationMethod::LSPS5OnionMessageIncoming}
/// Get a string which allows debug introspection of a WebhookNotificationMethod object
pub extern "C" fn WebhookNotificationMethod_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod }).into()}
/// Checks if two WebhookNotificationMethods contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn WebhookNotificationMethod_eq(a: &WebhookNotificationMethod, b: &WebhookNotificationMethod) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
/// Generates a non-cryptographic 64-bit hash of the WebhookNotificationMethod.
#[no_mangle]
pub extern "C" fn WebhookNotificationMethod_hash(o: &WebhookNotificationMethod) -> u64 {
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(&o.to_native(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
#[no_mangle]
/// Serialize the WebhookNotificationMethod object into a byte array which can be read by WebhookNotificationMethod_read
pub extern "C" fn WebhookNotificationMethod_write(obj: &crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(&unsafe { &*obj }.to_native())
}
#[allow(unused)]
pub(crate) extern "C" fn WebhookNotificationMethod_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	WebhookNotificationMethod_write(unsafe { &*(obj as *const WebhookNotificationMethod) })
}
#[no_mangle]
/// Read a WebhookNotificationMethod from a byte array, created by WebhookNotificationMethod_write
pub extern "C" fn WebhookNotificationMethod_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_WebhookNotificationMethodDecodeErrorZ {
	let res: Result<lightning_liquidity::lsps5::msgs::WebhookNotificationMethod, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::native_into(o) }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}

use lightning_liquidity::lsps5::msgs::WebhookNotification as nativeWebhookNotificationImport;
pub(crate) type nativeWebhookNotification = nativeWebhookNotificationImport;

/// Webhook notification payload.
#[must_use]
#[repr(C)]
pub struct WebhookNotification {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeWebhookNotification,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for WebhookNotification {
	type Target = nativeWebhookNotification;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for WebhookNotification { }
unsafe impl core::marker::Sync for WebhookNotification { }
impl Drop for WebhookNotification {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeWebhookNotification>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the WebhookNotification, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn WebhookNotification_free(this_obj: WebhookNotification) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn WebhookNotification_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeWebhookNotification) };
}
#[allow(unused)]
impl WebhookNotification {
	pub(crate) fn get_native_ref(&self) -> &'static nativeWebhookNotification {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeWebhookNotification {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeWebhookNotification {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Notification method with parameters.
#[no_mangle]
pub extern "C" fn WebhookNotification_get_method(this_ptr: &WebhookNotification) -> crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod {
	let mut inner_val = &mut WebhookNotification::get_native_mut_ref(this_ptr).method;
	crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod::from_native(inner_val)
}
/// Notification method with parameters.
#[no_mangle]
pub extern "C" fn WebhookNotification_set_method(this_ptr: &mut WebhookNotification, mut val: crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.method = val.into_native();
}
/// Constructs a new WebhookNotification given each field
#[must_use]
#[no_mangle]
pub extern "C" fn WebhookNotification_new(mut method_arg: crate::lightning_liquidity::lsps5::msgs::WebhookNotificationMethod) -> WebhookNotification {
	WebhookNotification { inner: ObjOps::heap_alloc(nativeWebhookNotification {
		method: method_arg.into_native(),
	}), is_owned: true }
}
/// Get a string which allows debug introspection of a WebhookNotification object
pub extern "C" fn WebhookNotification_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::WebhookNotification }).into()}
impl Clone for WebhookNotification {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeWebhookNotification>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn WebhookNotification_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeWebhookNotification) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the WebhookNotification
pub extern "C" fn WebhookNotification_clone(orig: &WebhookNotification) -> WebhookNotification {
	Clone::clone(orig)
}
/// Checks if two WebhookNotifications contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn WebhookNotification_eq(a: &WebhookNotification, b: &WebhookNotification) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// Create a webhook_registered notification.
#[must_use]
#[no_mangle]
pub extern "C" fn WebhookNotification_webhook_registered() -> crate::lightning_liquidity::lsps5::msgs::WebhookNotification {
	let mut ret = lightning_liquidity::lsps5::msgs::WebhookNotification::webhook_registered();
	crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Create a payment_incoming notification.
#[must_use]
#[no_mangle]
pub extern "C" fn WebhookNotification_payment_incoming() -> crate::lightning_liquidity::lsps5::msgs::WebhookNotification {
	let mut ret = lightning_liquidity::lsps5::msgs::WebhookNotification::payment_incoming();
	crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Create an expiry_soon notification.
#[must_use]
#[no_mangle]
pub extern "C" fn WebhookNotification_expiry_soon(mut timeout: u32) -> crate::lightning_liquidity::lsps5::msgs::WebhookNotification {
	let mut ret = lightning_liquidity::lsps5::msgs::WebhookNotification::expiry_soon(timeout);
	crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Create a liquidity_management_request notification.
#[must_use]
#[no_mangle]
pub extern "C" fn WebhookNotification_liquidity_management_request() -> crate::lightning_liquidity::lsps5::msgs::WebhookNotification {
	let mut ret = lightning_liquidity::lsps5::msgs::WebhookNotification::liquidity_management_request();
	crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Create an onion_message_incoming notification.
#[must_use]
#[no_mangle]
pub extern "C" fn WebhookNotification_onion_message_incoming() -> crate::lightning_liquidity::lsps5::msgs::WebhookNotification {
	let mut ret = lightning_liquidity::lsps5::msgs::WebhookNotification::onion_message_incoming();
	crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Encodes this notification into JSON which can be sent as the body of an HTTP request to
/// deliver the notification.
#[must_use]
#[no_mangle]
pub extern "C" fn WebhookNotification_to_request_body(this_arg: &crate::lightning_liquidity::lsps5::msgs::WebhookNotification) -> crate::c_types::Str {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.to_request_body();
	ret.into()
}

#[no_mangle]
/// Serialize the WebhookNotification object into a byte array which can be read by WebhookNotification_read
pub extern "C" fn WebhookNotification_write(obj: &crate::lightning_liquidity::lsps5::msgs::WebhookNotification) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn WebhookNotification_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning_liquidity::lsps5::msgs::nativeWebhookNotification) })
}
#[no_mangle]
/// Read a WebhookNotification from a byte array, created by WebhookNotification_write
pub extern "C" fn WebhookNotification_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_WebhookNotificationDecodeErrorZ {
	let res: Result<lightning_liquidity::lsps5::msgs::WebhookNotification, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// An LSPS5 protocol request.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum LSPS5Request {
	/// Register or update a webhook.
	SetWebhook(
		crate::lightning_liquidity::lsps5::msgs::SetWebhookRequest),
	/// List all registered webhooks.
	ListWebhooks(
		crate::lightning_liquidity::lsps5::msgs::ListWebhooksRequest),
	/// Remove a webhook.
	RemoveWebhook(
		crate::lightning_liquidity::lsps5::msgs::RemoveWebhookRequest),
}
use lightning_liquidity::lsps5::msgs::LSPS5Request as LSPS5RequestImport;
pub(crate) type nativeLSPS5Request = LSPS5RequestImport;

impl LSPS5Request {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5Request {
		match self {
			LSPS5Request::SetWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Request::SetWebhook (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
			LSPS5Request::ListWebhooks (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Request::ListWebhooks (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
			LSPS5Request::RemoveWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Request::RemoveWebhook (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5Request {
		match self {
			LSPS5Request::SetWebhook (mut a, ) => {
				nativeLSPS5Request::SetWebhook (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
			LSPS5Request::ListWebhooks (mut a, ) => {
				nativeLSPS5Request::ListWebhooks (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
			LSPS5Request::RemoveWebhook (mut a, ) => {
				nativeLSPS5Request::RemoveWebhook (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5RequestImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5Request) };
		match native {
			nativeLSPS5Request::SetWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Request::SetWebhook (
					crate::lightning_liquidity::lsps5::msgs::SetWebhookRequest { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
			nativeLSPS5Request::ListWebhooks (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Request::ListWebhooks (
					crate::lightning_liquidity::lsps5::msgs::ListWebhooksRequest { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
			nativeLSPS5Request::RemoveWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Request::RemoveWebhook (
					crate::lightning_liquidity::lsps5::msgs::RemoveWebhookRequest { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5Request) -> Self {
		match native {
			nativeLSPS5Request::SetWebhook (mut a, ) => {
				LSPS5Request::SetWebhook (
					crate::lightning_liquidity::lsps5::msgs::SetWebhookRequest { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
			nativeLSPS5Request::ListWebhooks (mut a, ) => {
				LSPS5Request::ListWebhooks (
					crate::lightning_liquidity::lsps5::msgs::ListWebhooksRequest { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
			nativeLSPS5Request::RemoveWebhook (mut a, ) => {
				LSPS5Request::RemoveWebhook (
					crate::lightning_liquidity::lsps5::msgs::RemoveWebhookRequest { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
		}
	}
}
/// Frees any resources used by the LSPS5Request
#[no_mangle]
pub extern "C" fn LSPS5Request_free(this_ptr: LSPS5Request) { }
/// Creates a copy of the LSPS5Request
#[no_mangle]
pub extern "C" fn LSPS5Request_clone(orig: &LSPS5Request) -> LSPS5Request {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Request_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5Request)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Request_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5Request) };
}
#[no_mangle]
/// Utility method to constructs a new SetWebhook-variant LSPS5Request
pub extern "C" fn LSPS5Request_set_webhook(a: crate::lightning_liquidity::lsps5::msgs::SetWebhookRequest) -> LSPS5Request {
	LSPS5Request::SetWebhook(a, )
}
#[no_mangle]
/// Utility method to constructs a new ListWebhooks-variant LSPS5Request
pub extern "C" fn LSPS5Request_list_webhooks(a: crate::lightning_liquidity::lsps5::msgs::ListWebhooksRequest) -> LSPS5Request {
	LSPS5Request::ListWebhooks(a, )
}
#[no_mangle]
/// Utility method to constructs a new RemoveWebhook-variant LSPS5Request
pub extern "C" fn LSPS5Request_remove_webhook(a: crate::lightning_liquidity::lsps5::msgs::RemoveWebhookRequest) -> LSPS5Request {
	LSPS5Request::RemoveWebhook(a, )
}
/// Get a string which allows debug introspection of a LSPS5Request object
pub extern "C" fn LSPS5Request_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5Request }).into()}
/// Checks if two LSPS5Requests contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5Request_eq(a: &LSPS5Request, b: &LSPS5Request) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
/// An LSPS5 protocol response.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum LSPS5Response {
	/// Response to [`SetWebhook`](SetWebhookRequest) request.
	SetWebhook(
		crate::lightning_liquidity::lsps5::msgs::SetWebhookResponse),
	/// Error response to [`SetWebhook`](SetWebhookRequest) request.
	SetWebhookError(
		crate::lightning_liquidity::lsps0::ser::LSPSResponseError),
	/// Response to [`ListWebhooks`](ListWebhooksRequest) request.
	ListWebhooks(
		crate::lightning_liquidity::lsps5::msgs::ListWebhooksResponse),
	/// Response to [`RemoveWebhook`](RemoveWebhookRequest) request.
	RemoveWebhook(
		crate::lightning_liquidity::lsps5::msgs::RemoveWebhookResponse),
	/// Error response to [`RemoveWebhook`](RemoveWebhookRequest) request.
	RemoveWebhookError(
		crate::lightning_liquidity::lsps0::ser::LSPSResponseError),
}
use lightning_liquidity::lsps5::msgs::LSPS5Response as LSPS5ResponseImport;
pub(crate) type nativeLSPS5Response = LSPS5ResponseImport;

impl LSPS5Response {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5Response {
		match self {
			LSPS5Response::SetWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Response::SetWebhook (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
			LSPS5Response::SetWebhookError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Response::SetWebhookError (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
			LSPS5Response::ListWebhooks (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Response::ListWebhooks (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
			LSPS5Response::RemoveWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Response::RemoveWebhook (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
			LSPS5Response::RemoveWebhookError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				nativeLSPS5Response::RemoveWebhookError (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5Response {
		match self {
			LSPS5Response::SetWebhook (mut a, ) => {
				nativeLSPS5Response::SetWebhook (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
			LSPS5Response::SetWebhookError (mut a, ) => {
				nativeLSPS5Response::SetWebhookError (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
			LSPS5Response::ListWebhooks (mut a, ) => {
				nativeLSPS5Response::ListWebhooks (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
			LSPS5Response::RemoveWebhook (mut a, ) => {
				nativeLSPS5Response::RemoveWebhook (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
			LSPS5Response::RemoveWebhookError (mut a, ) => {
				nativeLSPS5Response::RemoveWebhookError (
					*unsafe { Box::from_raw(a.take_inner()) },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5ResponseImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5Response) };
		match native {
			nativeLSPS5Response::SetWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Response::SetWebhook (
					crate::lightning_liquidity::lsps5::msgs::SetWebhookResponse { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
			nativeLSPS5Response::SetWebhookError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Response::SetWebhookError (
					crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
			nativeLSPS5Response::ListWebhooks (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Response::ListWebhooks (
					crate::lightning_liquidity::lsps5::msgs::ListWebhooksResponse { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
			nativeLSPS5Response::RemoveWebhook (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Response::RemoveWebhook (
					crate::lightning_liquidity::lsps5::msgs::RemoveWebhookResponse { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
			nativeLSPS5Response::RemoveWebhookError (ref a, ) => {
				let mut a_nonref = Clone::clone(a);
				LSPS5Response::RemoveWebhookError (
					crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5Response) -> Self {
		match native {
			nativeLSPS5Response::SetWebhook (mut a, ) => {
				LSPS5Response::SetWebhook (
					crate::lightning_liquidity::lsps5::msgs::SetWebhookResponse { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
			nativeLSPS5Response::SetWebhookError (mut a, ) => {
				LSPS5Response::SetWebhookError (
					crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
			nativeLSPS5Response::ListWebhooks (mut a, ) => {
				LSPS5Response::ListWebhooks (
					crate::lightning_liquidity::lsps5::msgs::ListWebhooksResponse { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
			nativeLSPS5Response::RemoveWebhook (mut a, ) => {
				LSPS5Response::RemoveWebhook (
					crate::lightning_liquidity::lsps5::msgs::RemoveWebhookResponse { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
			nativeLSPS5Response::RemoveWebhookError (mut a, ) => {
				LSPS5Response::RemoveWebhookError (
					crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: ObjOps::heap_alloc(a), is_owned: true },
				)
			},
		}
	}
}
/// Frees any resources used by the LSPS5Response
#[no_mangle]
pub extern "C" fn LSPS5Response_free(this_ptr: LSPS5Response) { }
/// Creates a copy of the LSPS5Response
#[no_mangle]
pub extern "C" fn LSPS5Response_clone(orig: &LSPS5Response) -> LSPS5Response {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Response_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5Response)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Response_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5Response) };
}
#[no_mangle]
/// Utility method to constructs a new SetWebhook-variant LSPS5Response
pub extern "C" fn LSPS5Response_set_webhook(a: crate::lightning_liquidity::lsps5::msgs::SetWebhookResponse) -> LSPS5Response {
	LSPS5Response::SetWebhook(a, )
}
#[no_mangle]
/// Utility method to constructs a new SetWebhookError-variant LSPS5Response
pub extern "C" fn LSPS5Response_set_webhook_error(a: crate::lightning_liquidity::lsps0::ser::LSPSResponseError) -> LSPS5Response {
	LSPS5Response::SetWebhookError(a, )
}
#[no_mangle]
/// Utility method to constructs a new ListWebhooks-variant LSPS5Response
pub extern "C" fn LSPS5Response_list_webhooks(a: crate::lightning_liquidity::lsps5::msgs::ListWebhooksResponse) -> LSPS5Response {
	LSPS5Response::ListWebhooks(a, )
}
#[no_mangle]
/// Utility method to constructs a new RemoveWebhook-variant LSPS5Response
pub extern "C" fn LSPS5Response_remove_webhook(a: crate::lightning_liquidity::lsps5::msgs::RemoveWebhookResponse) -> LSPS5Response {
	LSPS5Response::RemoveWebhook(a, )
}
#[no_mangle]
/// Utility method to constructs a new RemoveWebhookError-variant LSPS5Response
pub extern "C" fn LSPS5Response_remove_webhook_error(a: crate::lightning_liquidity::lsps0::ser::LSPSResponseError) -> LSPS5Response {
	LSPS5Response::RemoveWebhookError(a, )
}
/// Get a string which allows debug introspection of a LSPS5Response object
pub extern "C" fn LSPS5Response_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5Response }).into()}
/// Checks if two LSPS5Responses contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5Response_eq(a: &LSPS5Response, b: &LSPS5Response) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
/// An LSPS5 protocol message.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum LSPS5Message {
	/// A request variant.
	Request(
		crate::lightning_liquidity::lsps0::ser::LSPSRequestId,
		crate::lightning_liquidity::lsps5::msgs::LSPS5Request),
	/// A response variant.
	Response(
		crate::lightning_liquidity::lsps0::ser::LSPSRequestId,
		crate::lightning_liquidity::lsps5::msgs::LSPS5Response),
}
use lightning_liquidity::lsps5::msgs::LSPS5Message as LSPS5MessageImport;
pub(crate) type nativeLSPS5Message = LSPS5MessageImport;

impl LSPS5Message {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5Message {
		match self {
			LSPS5Message::Request (ref a, ref b, ) => {
				let mut a_nonref = Clone::clone(a);
				let mut b_nonref = Clone::clone(b);
				nativeLSPS5Message::Request (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
					b_nonref.into_native(),
				)
			},
			LSPS5Message::Response (ref a, ref b, ) => {
				let mut a_nonref = Clone::clone(a);
				let mut b_nonref = Clone::clone(b);
				nativeLSPS5Message::Response (
					*unsafe { Box::from_raw(a_nonref.take_inner()) },
					b_nonref.into_native(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5Message {
		match self {
			LSPS5Message::Request (mut a, mut b, ) => {
				nativeLSPS5Message::Request (
					*unsafe { Box::from_raw(a.take_inner()) },
					b.into_native(),
				)
			},
			LSPS5Message::Response (mut a, mut b, ) => {
				nativeLSPS5Message::Response (
					*unsafe { Box::from_raw(a.take_inner()) },
					b.into_native(),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5MessageImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5Message) };
		match native {
			nativeLSPS5Message::Request (ref a, ref b, ) => {
				let mut a_nonref = Clone::clone(a);
				let mut b_nonref = Clone::clone(b);
				LSPS5Message::Request (
					crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
					crate::lightning_liquidity::lsps5::msgs::LSPS5Request::native_into(b_nonref),
				)
			},
			nativeLSPS5Message::Response (ref a, ref b, ) => {
				let mut a_nonref = Clone::clone(a);
				let mut b_nonref = Clone::clone(b);
				LSPS5Message::Response (
					crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(a_nonref), is_owned: true },
					crate::lightning_liquidity::lsps5::msgs::LSPS5Response::native_into(b_nonref),
				)
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5Message) -> Self {
		match native {
			nativeLSPS5Message::Request (mut a, mut b, ) => {
				LSPS5Message::Request (
					crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(a), is_owned: true },
					crate::lightning_liquidity::lsps5::msgs::LSPS5Request::native_into(b),
				)
			},
			nativeLSPS5Message::Response (mut a, mut b, ) => {
				LSPS5Message::Response (
					crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(a), is_owned: true },
					crate::lightning_liquidity::lsps5::msgs::LSPS5Response::native_into(b),
				)
			},
		}
	}
}
/// Frees any resources used by the LSPS5Message
#[no_mangle]
pub extern "C" fn LSPS5Message_free(this_ptr: LSPS5Message) { }
/// Creates a copy of the LSPS5Message
#[no_mangle]
pub extern "C" fn LSPS5Message_clone(orig: &LSPS5Message) -> LSPS5Message {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Message_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5Message)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5Message_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5Message) };
}
#[no_mangle]
/// Utility method to constructs a new Request-variant LSPS5Message
pub extern "C" fn LSPS5Message_request(a: crate::lightning_liquidity::lsps0::ser::LSPSRequestId,b: crate::lightning_liquidity::lsps5::msgs::LSPS5Request) -> LSPS5Message {
	LSPS5Message::Request(a, b, )
}
#[no_mangle]
/// Utility method to constructs a new Response-variant LSPS5Message
pub extern "C" fn LSPS5Message_response(a: crate::lightning_liquidity::lsps0::ser::LSPSRequestId,b: crate::lightning_liquidity::lsps5::msgs::LSPS5Response) -> LSPS5Message {
	LSPS5Message::Response(a, b, )
}
/// Get a string which allows debug introspection of a LSPS5Message object
pub extern "C" fn LSPS5Message_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::msgs::LSPS5Message }).into()}
/// Checks if two LSPS5Messages contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5Message_eq(a: &LSPS5Message, b: &LSPS5Message) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
#[no_mangle]
/// Build a LSPSMessage from a LSPS5Message
pub extern "C" fn LSPSMessage_from_LSPS5Message(f: crate::lightning_liquidity::lsps5::msgs::LSPS5Message) -> crate::lightning_liquidity::lsps0::ser::LSPSMessage {
	let from_obj = f.into_native();
	crate::lightning_liquidity::lsps0::ser::LSPSMessage::native_into((lightning_liquidity::lsps0::ser::LSPSMessage::from(from_obj)))
}
