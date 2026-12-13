// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains bLIP-55 / LSPS5 event types

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// An event which an bLIP-55 / LSPS5 server should take some action in response to.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum LSPS5ServiceEvent {
	/// A notification needs to be sent to a client.
	///
	/// This event is triggered when the LSP needs to notify a client about an event
	/// via their registered webhook.
	///
	/// The LSP should send an HTTP POST to the [`url`], using the
	/// JSON-serialized [`notification`] (via [`WebhookNotification::to_request_body`]) as the body
	/// and including the `headers`.  If the HTTP request fails, the LSP may implement a retry
	/// policy according to its implementation preferences.
	///
	/// The notification is signed using the LSP's node ID to ensure authenticity
	/// when received by the client. The client verifies this signature using
	/// [`validate`], which guards against replay attacks and tampering.
	///
	/// **Note: ** This event will be persisted across restarts.
	///
	/// [`validate`]: super::validator::LSPS5Validator::validate
	/// [`url`]: super::msgs::LSPS5WebhookUrl
	/// [`notification`]: super::msgs::WebhookNotification
	SendWebhookNotification {
		/// Client node ID to be notified.
		counterparty_node_id: crate::c_types::PublicKey,
		/// [`App name`] to be notified.
		///
		/// This identifies which webhook registration should be notified.
		///
		/// [`App name`]: super::msgs::LSPS5AppName
		app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName,
		/// URL to be called.
		///
		/// This is the [`webhook URL`] provided by the client during registration.
		///
		/// Obviously as the URL provided here is untrusted you should check whether it would
		/// access any internal or private resources and decline to send the request if it is.
		///
		/// [`webhook URL`]: super::msgs::LSPS5WebhookUrl
		url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl,
		/// Notification method with its parameters.
		///
		/// This contains the type of notification and any associated data to be sent to the client.
		notification: crate::lightning_liquidity::lsps5::msgs::WebhookNotification,
		/// Headers to be included in the HTTP POST request.
		///
		/// This is a map of HTTP header key-value pairs. It will include:
		/// - `\"Content-Type\"`: with a value like `\"application/json\"`.
		/// - `\"x-lsps5-timestamp\"`: with the timestamp in RFC3339 format (`\"YYYY-MM-DDThh:mm:ss.uuuZ\"`).
		/// - `\"x-lsps5-signature\"`: with the signature of the notification payload, signed using the LSP's node ID.
		/// Other custom headers may also be included as needed.
		headers: crate::c_types::derived::CVec_C2Tuple_StrStrZZ,
	},
}
use lightning_liquidity::lsps5::event::LSPS5ServiceEvent as LSPS5ServiceEventImport;
pub(crate) type nativeLSPS5ServiceEvent = LSPS5ServiceEventImport;

impl LSPS5ServiceEvent {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5ServiceEvent {
		match self {
			LSPS5ServiceEvent::SendWebhookNotification {ref counterparty_node_id, ref app_name, ref url, ref notification, ref headers, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut url_nonref = Clone::clone(url);
				let mut notification_nonref = Clone::clone(notification);
				let mut headers_nonref = Clone::clone(headers);
				let mut local_headers_nonref = Vec::new(); for mut item in headers_nonref.into_rust().drain(..) { local_headers_nonref.push( { let (mut orig_headers_nonref_0_0, mut orig_headers_nonref_0_1) = item.to_rust(); let mut local_headers_nonref_0 = (orig_headers_nonref_0_0.into_string(), orig_headers_nonref_0_1.into_string()); local_headers_nonref_0 }); };
				nativeLSPS5ServiceEvent::SendWebhookNotification {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					app_name: *unsafe { Box::from_raw(app_name_nonref.take_inner()) },
					url: *unsafe { Box::from_raw(url_nonref.take_inner()) },
					notification: *unsafe { Box::from_raw(notification_nonref.take_inner()) },
					headers: local_headers_nonref,
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5ServiceEvent {
		match self {
			LSPS5ServiceEvent::SendWebhookNotification {mut counterparty_node_id, mut app_name, mut url, mut notification, mut headers, } => {
				let mut local_headers = Vec::new(); for mut item in headers.into_rust().drain(..) { local_headers.push( { let (mut orig_headers_0_0, mut orig_headers_0_1) = item.to_rust(); let mut local_headers_0 = (orig_headers_0_0.into_string(), orig_headers_0_1.into_string()); local_headers_0 }); };
				nativeLSPS5ServiceEvent::SendWebhookNotification {
					counterparty_node_id: counterparty_node_id.into_rust(),
					app_name: *unsafe { Box::from_raw(app_name.take_inner()) },
					url: *unsafe { Box::from_raw(url.take_inner()) },
					notification: *unsafe { Box::from_raw(notification.take_inner()) },
					headers: local_headers,
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5ServiceEventImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5ServiceEvent) };
		match native {
			nativeLSPS5ServiceEvent::SendWebhookNotification {ref counterparty_node_id, ref app_name, ref url, ref notification, ref headers, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut url_nonref = Clone::clone(url);
				let mut notification_nonref = Clone::clone(notification);
				let mut headers_nonref = Clone::clone(headers);
				let mut local_headers_nonref = Vec::new(); for mut item in headers_nonref.drain(..) { local_headers_nonref.push( { let (mut orig_headers_nonref_0_0, mut orig_headers_nonref_0_1) = item; let mut local_headers_nonref_0 = (orig_headers_nonref_0_0.into(), orig_headers_nonref_0_1.into()).into(); local_headers_nonref_0 }); };
				LSPS5ServiceEvent::SendWebhookNotification {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name_nonref), is_owned: true },
					url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(url_nonref), is_owned: true },
					notification: crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(notification_nonref), is_owned: true },
					headers: local_headers_nonref.into(),
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5ServiceEvent) -> Self {
		match native {
			nativeLSPS5ServiceEvent::SendWebhookNotification {mut counterparty_node_id, mut app_name, mut url, mut notification, mut headers, } => {
				let mut local_headers = Vec::new(); for mut item in headers.drain(..) { local_headers.push( { let (mut orig_headers_0_0, mut orig_headers_0_1) = item; let mut local_headers_0 = (orig_headers_0_0.into(), orig_headers_0_1.into()).into(); local_headers_0 }); };
				LSPS5ServiceEvent::SendWebhookNotification {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name), is_owned: true },
					url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(url), is_owned: true },
					notification: crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: ObjOps::heap_alloc(notification), is_owned: true },
					headers: local_headers.into(),
				}
			},
		}
	}
}
/// Frees any resources used by the LSPS5ServiceEvent
#[no_mangle]
pub extern "C" fn LSPS5ServiceEvent_free(this_ptr: LSPS5ServiceEvent) { }
/// Creates a copy of the LSPS5ServiceEvent
#[no_mangle]
pub extern "C" fn LSPS5ServiceEvent_clone(orig: &LSPS5ServiceEvent) -> LSPS5ServiceEvent {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ServiceEvent_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5ServiceEvent)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ServiceEvent_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5ServiceEvent) };
}
#[no_mangle]
/// Utility method to constructs a new SendWebhookNotification-variant LSPS5ServiceEvent
pub extern "C" fn LSPS5ServiceEvent_send_webhook_notification(counterparty_node_id: crate::c_types::PublicKey, app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName, url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl, notification: crate::lightning_liquidity::lsps5::msgs::WebhookNotification, headers: crate::c_types::derived::CVec_C2Tuple_StrStrZZ) -> LSPS5ServiceEvent {
	LSPS5ServiceEvent::SendWebhookNotification {
		counterparty_node_id,
		app_name,
		url,
		notification,
		headers,
	}
}
/// Get a string which allows debug introspection of a LSPS5ServiceEvent object
pub extern "C" fn LSPS5ServiceEvent_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent }).into()}
/// Checks if two LSPS5ServiceEvents contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5ServiceEvent_eq(a: &LSPS5ServiceEvent, b: &LSPS5ServiceEvent) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
#[no_mangle]
/// Serialize the LSPS5ServiceEvent object into a byte array which can be read by LSPS5ServiceEvent_read
pub extern "C" fn LSPS5ServiceEvent_write(obj: &crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(&unsafe { &*obj }.to_native())
}
#[allow(unused)]
pub(crate) extern "C" fn LSPS5ServiceEvent_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	LSPS5ServiceEvent_write(unsafe { &*(obj as *const LSPS5ServiceEvent) })
}
#[no_mangle]
/// Read a LSPS5ServiceEvent from a byte array, created by LSPS5ServiceEvent_write
pub extern "C" fn LSPS5ServiceEvent_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_LSPS5ServiceEventDecodeErrorZ {
	let res: Result<lightning_liquidity::lsps5::event::LSPS5ServiceEvent, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent::native_into(o) }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// An event which an LSPS5 client should take some action in response to.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum LSPS5ClientEvent {
	/// A webhook was successfully registered with the LSP.
	///
	/// This event is triggered when the LSP confirms successful registration
	/// of a webhook via [`lsps5.set_webhook`].
	///
	/// If `no_change` is `false` (indicating the registered webhook is a new registration),
	/// the LSP will also emit a [`SendWebhookNotification`] event with a [`webhook_registered`] notification
	/// to notify the client about this registration.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`lsps5.set_webhook`]: super::msgs::LSPS5Request::SetWebhook
	/// [`SendWebhookNotification`]: super::event::LSPS5ServiceEvent::SendWebhookNotification
	/// [`webhook_registered`]: super::msgs::WebhookNotificationMethod::LSPS5WebhookRegistered
	WebhookRegistered {
		/// The node id of the LSP that confirmed the registration.
		counterparty_node_id: crate::c_types::PublicKey,
		/// Current number of webhooks registered for this client.
		num_webhooks: u32,
		/// Maximum number of webhooks allowed by LSP.
		max_webhooks: u32,
		/// Whether this was an unchanged registration (same app_name and URL).
		/// If true, the LSP didn't send a webhook notification for this registration.
		no_change: bool,
		/// The app name that was registered.
		app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName,
		/// The webhook URL that was registered.
		url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl,
		/// The identifier of the issued bLIP-55 / LSPS5 webhook registration request.
		///
		/// This can be used to track which request this event corresponds to.
		request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId,
	},
	/// A webhook registration attempt failed.
	///
	/// This event is triggered when the LSP rejects a webhook registration
	/// via [`lsps5.set_webhook`].
	///
	/// Possible errors:
	/// - The [`app_name`] exceeds [`MAX_APP_NAME_LENGTH`] (error [`AppNameTooLong`]).
	/// - The [`url`] exceeds [`MAX_WEBHOOK_URL_LENGTH`] (error [`WebhookUrlTooLong`]).
	/// - The [`url`] uses an unsupported protocol. HTTPS is required (error [`UnsupportedProtocol`]).
	/// - Maximum number of webhooks per client has been reached (error [`TooManyWebhooks`]). Remove a webhook before
	///  registering a new one.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`lsps5.set_webhook`]: super::msgs::LSPS5Request::SetWebhook
	/// [`app_name`]: super::msgs::LSPS5AppName
	/// [`url`]: super::msgs::LSPS5WebhookUrl
	/// [`MAX_APP_NAME_LENGTH`]: super::msgs::MAX_APP_NAME_LENGTH
	/// [`MAX_WEBHOOK_URL_LENGTH`]: super::msgs::MAX_WEBHOOK_URL_LENGTH
	/// [`AppNameTooLong`]: super::msgs::LSPS5ProtocolError::AppNameTooLong
	/// [`WebhookUrlTooLong`]: super::msgs::LSPS5ProtocolError::WebhookUrlTooLong
	/// [`UnsupportedProtocol`]: super::msgs::LSPS5ProtocolError::UnsupportedProtocol
	/// [`TooManyWebhooks`]: super::msgs::LSPS5ProtocolError::TooManyWebhooks
	WebhookRegistrationFailed {
		/// The node id of the LSP that rejected the registration.
		counterparty_node_id: crate::c_types::PublicKey,
		/// Error from the LSP.
		error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error,
		/// The app name that was attempted.
		app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName,
		/// The webhook URL that was attempted.
		url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl,
		/// The identifier of the issued bLIP-55 / LSPS5 webhook registration request.
		///
		/// This can be used to track which request this event corresponds to.
		request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId,
	},
	/// The list of registered webhooks was successfully retrieved.
	///
	/// This event is triggered when the LSP responds to a
	/// [`lsps5.list_webhooks`] request.
	///
	/// [`lsps5.list_webhooks`]: super::msgs::LSPS5Request::ListWebhooks
	WebhooksListed {
		/// The node id of the LSP that provided the list.
		counterparty_node_id: crate::c_types::PublicKey,
		/// List of app names with registered webhooks.
		app_names: crate::c_types::derived::CVec_LSPS5AppNameZ,
		/// Maximum number of webhooks allowed by LSP.
		max_webhooks: u32,
		/// The identifier of the issued bLIP-55 / LSPS5 list webhooks request.
		///
		/// This can be used to track which request this event corresponds to.
		request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId,
	},
	/// A webhook was successfully removed.
	///
	/// This event is triggered when the LSP confirms successful removal
	/// of a webhook via [`lsps5.remove_webhook`]. The webhook registration
	/// has been deleted from the LSP's system and will no longer receive
	/// notifications.
	///
	/// After this event, the app_name is free to be reused for a new webhook
	/// registration if desired.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`lsps5.remove_webhook`]: super::msgs::LSPS5Request::RemoveWebhook
	WebhookRemoved {
		/// The node id of the LSP that confirmed the removal.
		counterparty_node_id: crate::c_types::PublicKey,
		/// The app name that was removed.
		app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName,
		/// The identifier of the issued bLIP-55 / LSPS5 remove webhook request.
		///
		/// This can be used to track which request this event corresponds to.
		request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId,
	},
	/// A webhook removal attempt failed.
	///
	/// This event is triggered when the LSP rejects a webhook removal
	/// via [`lsps5.remove_webhook`].
	///
	/// The most common error is [`LSPS5ProtocolError::AppNameNotFound`]
	/// (error code [`LSPS5_APP_NAME_NOT_FOUND_ERROR_CODE`]), which indicates
	/// the given [`app_name`] was not found in the LSP's registration database.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`lsps5.remove_webhook`]: super::msgs::LSPS5Request::RemoveWebhook
	/// [`AppNameNotFound`]: super::msgs::LSPS5ProtocolError::AppNameNotFound
	/// [`LSPS5ProtocolError::AppNameNotFound`]: super::msgs::LSPS5ProtocolError::AppNameNotFound
	/// [`LSPS5_APP_NAME_NOT_FOUND_ERROR_CODE`]: super::msgs::LSPS5_APP_NAME_NOT_FOUND_ERROR_CODE
	/// [`app_name`]: super::msgs::LSPS5AppName
	WebhookRemovalFailed {
		/// The node id of the LSP that rejected the removal.
		counterparty_node_id: crate::c_types::PublicKey,
		/// Error from the LSP.
		error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error,
		/// The app name that was attempted to be removed.
		app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName,
		/// The identifier of the issued bLIP-55 / LSPS5 remove webhook request.
		///
		/// This can be used to track which request this event corresponds to.
		request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId,
	},
}
use lightning_liquidity::lsps5::event::LSPS5ClientEvent as LSPS5ClientEventImport;
pub(crate) type nativeLSPS5ClientEvent = LSPS5ClientEventImport;

impl LSPS5ClientEvent {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeLSPS5ClientEvent {
		match self {
			LSPS5ClientEvent::WebhookRegistered {ref counterparty_node_id, ref num_webhooks, ref max_webhooks, ref no_change, ref app_name, ref url, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut num_webhooks_nonref = Clone::clone(num_webhooks);
				let mut max_webhooks_nonref = Clone::clone(max_webhooks);
				let mut no_change_nonref = Clone::clone(no_change);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut url_nonref = Clone::clone(url);
				let mut request_id_nonref = Clone::clone(request_id);
				nativeLSPS5ClientEvent::WebhookRegistered {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					num_webhooks: num_webhooks_nonref,
					max_webhooks: max_webhooks_nonref,
					no_change: no_change_nonref,
					app_name: *unsafe { Box::from_raw(app_name_nonref.take_inner()) },
					url: *unsafe { Box::from_raw(url_nonref.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id_nonref.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhookRegistrationFailed {ref counterparty_node_id, ref error, ref app_name, ref url, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut error_nonref = Clone::clone(error);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut url_nonref = Clone::clone(url);
				let mut request_id_nonref = Clone::clone(request_id);
				nativeLSPS5ClientEvent::WebhookRegistrationFailed {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					error: error_nonref.into_native(),
					app_name: *unsafe { Box::from_raw(app_name_nonref.take_inner()) },
					url: *unsafe { Box::from_raw(url_nonref.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id_nonref.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhooksListed {ref counterparty_node_id, ref app_names, ref max_webhooks, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut app_names_nonref = Clone::clone(app_names);
				let mut local_app_names_nonref = Vec::new(); for mut item in app_names_nonref.into_rust().drain(..) { local_app_names_nonref.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
				let mut max_webhooks_nonref = Clone::clone(max_webhooks);
				let mut request_id_nonref = Clone::clone(request_id);
				nativeLSPS5ClientEvent::WebhooksListed {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					app_names: local_app_names_nonref,
					max_webhooks: max_webhooks_nonref,
					request_id: *unsafe { Box::from_raw(request_id_nonref.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhookRemoved {ref counterparty_node_id, ref app_name, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut request_id_nonref = Clone::clone(request_id);
				nativeLSPS5ClientEvent::WebhookRemoved {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					app_name: *unsafe { Box::from_raw(app_name_nonref.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id_nonref.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhookRemovalFailed {ref counterparty_node_id, ref error, ref app_name, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut error_nonref = Clone::clone(error);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut request_id_nonref = Clone::clone(request_id);
				nativeLSPS5ClientEvent::WebhookRemovalFailed {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					error: error_nonref.into_native(),
					app_name: *unsafe { Box::from_raw(app_name_nonref.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id_nonref.take_inner()) },
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeLSPS5ClientEvent {
		match self {
			LSPS5ClientEvent::WebhookRegistered {mut counterparty_node_id, mut num_webhooks, mut max_webhooks, mut no_change, mut app_name, mut url, mut request_id, } => {
				nativeLSPS5ClientEvent::WebhookRegistered {
					counterparty_node_id: counterparty_node_id.into_rust(),
					num_webhooks: num_webhooks,
					max_webhooks: max_webhooks,
					no_change: no_change,
					app_name: *unsafe { Box::from_raw(app_name.take_inner()) },
					url: *unsafe { Box::from_raw(url.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhookRegistrationFailed {mut counterparty_node_id, mut error, mut app_name, mut url, mut request_id, } => {
				nativeLSPS5ClientEvent::WebhookRegistrationFailed {
					counterparty_node_id: counterparty_node_id.into_rust(),
					error: error.into_native(),
					app_name: *unsafe { Box::from_raw(app_name.take_inner()) },
					url: *unsafe { Box::from_raw(url.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhooksListed {mut counterparty_node_id, mut app_names, mut max_webhooks, mut request_id, } => {
				let mut local_app_names = Vec::new(); for mut item in app_names.into_rust().drain(..) { local_app_names.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
				nativeLSPS5ClientEvent::WebhooksListed {
					counterparty_node_id: counterparty_node_id.into_rust(),
					app_names: local_app_names,
					max_webhooks: max_webhooks,
					request_id: *unsafe { Box::from_raw(request_id.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhookRemoved {mut counterparty_node_id, mut app_name, mut request_id, } => {
				nativeLSPS5ClientEvent::WebhookRemoved {
					counterparty_node_id: counterparty_node_id.into_rust(),
					app_name: *unsafe { Box::from_raw(app_name.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id.take_inner()) },
				}
			},
			LSPS5ClientEvent::WebhookRemovalFailed {mut counterparty_node_id, mut error, mut app_name, mut request_id, } => {
				nativeLSPS5ClientEvent::WebhookRemovalFailed {
					counterparty_node_id: counterparty_node_id.into_rust(),
					error: error.into_native(),
					app_name: *unsafe { Box::from_raw(app_name.take_inner()) },
					request_id: *unsafe { Box::from_raw(request_id.take_inner()) },
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &LSPS5ClientEventImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeLSPS5ClientEvent) };
		match native {
			nativeLSPS5ClientEvent::WebhookRegistered {ref counterparty_node_id, ref num_webhooks, ref max_webhooks, ref no_change, ref app_name, ref url, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut num_webhooks_nonref = Clone::clone(num_webhooks);
				let mut max_webhooks_nonref = Clone::clone(max_webhooks);
				let mut no_change_nonref = Clone::clone(no_change);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut url_nonref = Clone::clone(url);
				let mut request_id_nonref = Clone::clone(request_id);
				LSPS5ClientEvent::WebhookRegistered {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					num_webhooks: num_webhooks_nonref,
					max_webhooks: max_webhooks_nonref,
					no_change: no_change_nonref,
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name_nonref), is_owned: true },
					url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(url_nonref), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id_nonref), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhookRegistrationFailed {ref counterparty_node_id, ref error, ref app_name, ref url, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut error_nonref = Clone::clone(error);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut url_nonref = Clone::clone(url);
				let mut request_id_nonref = Clone::clone(request_id);
				LSPS5ClientEvent::WebhookRegistrationFailed {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(error_nonref),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name_nonref), is_owned: true },
					url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(url_nonref), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id_nonref), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhooksListed {ref counterparty_node_id, ref app_names, ref max_webhooks, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut app_names_nonref = Clone::clone(app_names);
				let mut local_app_names_nonref = Vec::new(); for mut item in app_names_nonref.drain(..) { local_app_names_nonref.push( { crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
				let mut max_webhooks_nonref = Clone::clone(max_webhooks);
				let mut request_id_nonref = Clone::clone(request_id);
				LSPS5ClientEvent::WebhooksListed {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					app_names: local_app_names_nonref.into(),
					max_webhooks: max_webhooks_nonref,
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id_nonref), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhookRemoved {ref counterparty_node_id, ref app_name, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut request_id_nonref = Clone::clone(request_id);
				LSPS5ClientEvent::WebhookRemoved {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name_nonref), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id_nonref), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhookRemovalFailed {ref counterparty_node_id, ref error, ref app_name, ref request_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut error_nonref = Clone::clone(error);
				let mut app_name_nonref = Clone::clone(app_name);
				let mut request_id_nonref = Clone::clone(request_id);
				LSPS5ClientEvent::WebhookRemovalFailed {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(error_nonref),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name_nonref), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id_nonref), is_owned: true },
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeLSPS5ClientEvent) -> Self {
		match native {
			nativeLSPS5ClientEvent::WebhookRegistered {mut counterparty_node_id, mut num_webhooks, mut max_webhooks, mut no_change, mut app_name, mut url, mut request_id, } => {
				LSPS5ClientEvent::WebhookRegistered {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					num_webhooks: num_webhooks,
					max_webhooks: max_webhooks,
					no_change: no_change,
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name), is_owned: true },
					url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(url), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhookRegistrationFailed {mut counterparty_node_id, mut error, mut app_name, mut url, mut request_id, } => {
				LSPS5ClientEvent::WebhookRegistrationFailed {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(error),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name), is_owned: true },
					url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: ObjOps::heap_alloc(url), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhooksListed {mut counterparty_node_id, mut app_names, mut max_webhooks, mut request_id, } => {
				let mut local_app_names = Vec::new(); for mut item in app_names.drain(..) { local_app_names.push( { crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
				LSPS5ClientEvent::WebhooksListed {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					app_names: local_app_names.into(),
					max_webhooks: max_webhooks,
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhookRemoved {mut counterparty_node_id, mut app_name, mut request_id, } => {
				LSPS5ClientEvent::WebhookRemoved {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id), is_owned: true },
				}
			},
			nativeLSPS5ClientEvent::WebhookRemovalFailed {mut counterparty_node_id, mut error, mut app_name, mut request_id, } => {
				LSPS5ClientEvent::WebhookRemovalFailed {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error::native_into(error),
					app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: ObjOps::heap_alloc(app_name), is_owned: true },
					request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: ObjOps::heap_alloc(request_id), is_owned: true },
				}
			},
		}
	}
}
/// Frees any resources used by the LSPS5ClientEvent
#[no_mangle]
pub extern "C" fn LSPS5ClientEvent_free(this_ptr: LSPS5ClientEvent) { }
/// Creates a copy of the LSPS5ClientEvent
#[no_mangle]
pub extern "C" fn LSPS5ClientEvent_clone(orig: &LSPS5ClientEvent) -> LSPS5ClientEvent {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ClientEvent_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const LSPS5ClientEvent)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn LSPS5ClientEvent_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut LSPS5ClientEvent) };
}
#[no_mangle]
/// Utility method to constructs a new WebhookRegistered-variant LSPS5ClientEvent
pub extern "C" fn LSPS5ClientEvent_webhook_registered(counterparty_node_id: crate::c_types::PublicKey, num_webhooks: u32, max_webhooks: u32, no_change: bool, app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName, url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl, request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId) -> LSPS5ClientEvent {
	LSPS5ClientEvent::WebhookRegistered {
		counterparty_node_id,
		num_webhooks,
		max_webhooks,
		no_change,
		app_name,
		url,
		request_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new WebhookRegistrationFailed-variant LSPS5ClientEvent
pub extern "C" fn LSPS5ClientEvent_webhook_registration_failed(counterparty_node_id: crate::c_types::PublicKey, error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error, app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName, url: crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl, request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId) -> LSPS5ClientEvent {
	LSPS5ClientEvent::WebhookRegistrationFailed {
		counterparty_node_id,
		error,
		app_name,
		url,
		request_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new WebhooksListed-variant LSPS5ClientEvent
pub extern "C" fn LSPS5ClientEvent_webhooks_listed(counterparty_node_id: crate::c_types::PublicKey, app_names: crate::c_types::derived::CVec_LSPS5AppNameZ, max_webhooks: u32, request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId) -> LSPS5ClientEvent {
	LSPS5ClientEvent::WebhooksListed {
		counterparty_node_id,
		app_names,
		max_webhooks,
		request_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new WebhookRemoved-variant LSPS5ClientEvent
pub extern "C" fn LSPS5ClientEvent_webhook_removed(counterparty_node_id: crate::c_types::PublicKey, app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName, request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId) -> LSPS5ClientEvent {
	LSPS5ClientEvent::WebhookRemoved {
		counterparty_node_id,
		app_name,
		request_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new WebhookRemovalFailed-variant LSPS5ClientEvent
pub extern "C" fn LSPS5ClientEvent_webhook_removal_failed(counterparty_node_id: crate::c_types::PublicKey, error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error, app_name: crate::lightning_liquidity::lsps5::msgs::LSPS5AppName, request_id: crate::lightning_liquidity::lsps0::ser::LSPSRequestId) -> LSPS5ClientEvent {
	LSPS5ClientEvent::WebhookRemovalFailed {
		counterparty_node_id,
		error,
		app_name,
		request_id,
	}
}
/// Get a string which allows debug introspection of a LSPS5ClientEvent object
pub extern "C" fn LSPS5ClientEvent_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning_liquidity::lsps5::event::LSPS5ClientEvent }).into()}
/// Checks if two LSPS5ClientEvents contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn LSPS5ClientEvent_eq(a: &LSPS5ClientEvent, b: &LSPS5ClientEvent) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
