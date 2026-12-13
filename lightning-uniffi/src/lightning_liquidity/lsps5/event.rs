// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains bLIP-55 / LSPS5 event types

/// An event which an bLIP-55 / LSPS5 server should take some action in response to.
#[derive(Clone, uniffi::Enum)]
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
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SendWebhookNotification {
		/// Client node ID to be notified.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// [`App name`] to be notified.
		///
		/// This identifies which webhook registration should be notified.
		///
		/// [`App name`]: super::msgs::LSPS5AppName
		app_name: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>,
		/// URL to be called.
		///
		/// This is the [`webhook URL`] provided by the client during registration.
		///
		/// Obviously as the URL provided here is untrusted you should check whether it would
		/// access any internal or private resources and decline to send the request if it is.
		///
		/// [`webhook URL`]: super::msgs::LSPS5WebhookUrl
		url: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>,
		/// Notification method with its parameters.
		///
		/// This contains the type of notification and any associated data to be sent to the client.
		notification: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::WebhookNotification>,
		/// Headers to be included in the HTTP POST request.
		///
		/// This is a map of HTTP header key-value pairs. It will include:
		/// - `\"Content-Type\"`: with a value like `\"application/json\"`.
		/// - `\"x-lsps5-timestamp\"`: with the timestamp in RFC3339 format (`\"YYYY-MM-DDThh:mm:ss.uuuZ\"`).
		///
		/// (documentation truncated - see the rust-lightning documentation)
		headers: Vec<crate::tuples::TupleStringString>,
	},
}
impl LSPS5ServiceEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::event::LSPS5ServiceEvent) -> Self {
		match native {
			lightning_liquidity::lsps5::event::LSPS5ServiceEvent::SendWebhookNotification { counterparty_node_id, app_name, url, notification, headers, .. } => LSPS5ServiceEvent::SendWebhookNotification {
				counterparty_node_id: Clone::clone(counterparty_node_id),
				app_name: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(app_name)) }),
				url: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: std::sync::RwLock::new(Clone::clone(url)) }),
				notification: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: std::sync::RwLock::new(Clone::clone(notification)) }),
				headers: headers.iter().map(|inner_val| crate::tuples::TupleStringString { a: (&(inner_val).0).clone(), b: (&(inner_val).1).clone(), }).collect(),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5ServiceEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps5::event::LSPS5ServiceEvent {
		match self {
			LSPS5ServiceEvent::SendWebhookNotification { counterparty_node_id, app_name, url, notification, headers, } => lightning_liquidity::lsps5::event::LSPS5ServiceEvent::SendWebhookNotification {
				counterparty_node_id: counterparty_node_id,
				app_name: { let inner_lock = app_name.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				url: { let inner_lock = url.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				notification: { let inner_lock = notification.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				headers: headers.into_iter().map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b) }).collect(),
			},
		}
	}
}

/// Serialize the LSPS5ServiceEvent into a byte array which can be read by lsps5_service_event_read
#[uniffi::export]
pub fn lsps5_service_event_write(obj: crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a LSPS5ServiceEvent from a byte array, created by lsps5_service_event_write
#[uniffi::export]
pub fn lsps5_service_event_read(ser: Vec<u8>) -> Result<crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent, crate::lightning::ln::msgs::DecodeError> {
	match <lightning_liquidity::lsps5::event::LSPS5ServiceEvent as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps5::event::LSPS5ServiceEvent::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// An event which an LSPS5 client should take some action in response to.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS5ClientEvent {
	/// A webhook was successfully registered with the LSP.
	///
	/// This event is triggered when the LSP confirms successful registration
	/// of a webhook via [`lsps5.set_webhook`].
	///
	/// If `no_change` is `false` (indicating the registered webhook is a new registration),
	/// the LSP will also emit a [`SendWebhookNotification`] event with a [`webhook_registered`] notification
	///
	/// (documentation truncated - see the rust-lightning documentation)
	WebhookRegistered {
		/// The node id of the LSP that confirmed the registration.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// Current number of webhooks registered for this client.
		num_webhooks: u32,
		/// Maximum number of webhooks allowed by LSP.
		max_webhooks: u32,
		/// Whether this was an unchanged registration (same app_name and URL).
		///
		/// (documentation truncated - see the rust-lightning documentation)
		no_change: bool,
		/// The app name that was registered.
		app_name: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>,
		/// The webhook URL that was registered.
		url: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>,
		/// The identifier of the issued bLIP-55 / LSPS5 webhook registration request.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
	},
	/// A webhook registration attempt failed.
	///
	/// This event is triggered when the LSP rejects a webhook registration
	/// via [`lsps5.set_webhook`].
	///
	/// Possible errors:
	/// - The [`app_name`] exceeds [`MAX_APP_NAME_LENGTH`] (error [`AppNameTooLong`]).
	/// - The [`url`] exceeds [`MAX_WEBHOOK_URL_LENGTH`] (error [`WebhookUrlTooLong`]).
	///
	/// (documentation truncated - see the rust-lightning documentation)
	WebhookRegistrationFailed {
		/// The node id of the LSP that rejected the registration.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// Error from the LSP.
		error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error,
		/// The app name that was attempted.
		app_name: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>,
		/// The webhook URL that was attempted.
		url: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl>,
		/// The identifier of the issued bLIP-55 / LSPS5 webhook registration request.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
	},
	/// The list of registered webhooks was successfully retrieved.
	///
	/// This event is triggered when the LSP responds to a
	/// [`lsps5.list_webhooks`] request.
	///
	/// [`lsps5.list_webhooks`]: super::msgs::LSPS5Request::ListWebhooks
	WebhooksListed {
		/// The node id of the LSP that provided the list.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// List of app names with registered webhooks.
		app_names: Vec<std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>>,
		/// Maximum number of webhooks allowed by LSP.
		max_webhooks: u32,
		/// The identifier of the issued bLIP-55 / LSPS5 list webhooks request.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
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
	///
	/// (documentation truncated - see the rust-lightning documentation)
	WebhookRemoved {
		/// The node id of the LSP that confirmed the removal.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The app name that was removed.
		app_name: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>,
		/// The identifier of the issued bLIP-55 / LSPS5 remove webhook request.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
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
	///
	/// (documentation truncated - see the rust-lightning documentation)
	WebhookRemovalFailed {
		/// The node id of the LSP that rejected the removal.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// Error from the LSP.
		error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error,
		/// The app name that was attempted to be removed.
		app_name: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::LSPS5AppName>,
		/// The identifier of the issued bLIP-55 / LSPS5 remove webhook request.
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
	},
}
impl LSPS5ClientEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps5::event::LSPS5ClientEvent) -> Self {
		match native {
			lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRegistered { counterparty_node_id, num_webhooks, max_webhooks, no_change, app_name, url, request_id, .. } => LSPS5ClientEvent::WebhookRegistered {
				counterparty_node_id: Clone::clone(counterparty_node_id),
				num_webhooks: *num_webhooks,
				max_webhooks: *max_webhooks,
				no_change: *no_change,
				app_name: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(app_name)) }),
				url: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: std::sync::RwLock::new(Clone::clone(url)) }),
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
			},
			lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRegistrationFailed { counterparty_node_id, error, app_name, url, request_id, .. } => LSPS5ClientEvent::WebhookRegistrationFailed {
				counterparty_node_id: Clone::clone(counterparty_node_id),
				error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(error),
				app_name: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(app_name)) }),
				url: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5WebhookUrl { inner: std::sync::RwLock::new(Clone::clone(url)) }),
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
			},
			lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhooksListed { counterparty_node_id, app_names, max_webhooks, request_id, .. } => LSPS5ClientEvent::WebhooksListed {
				counterparty_node_id: Clone::clone(counterparty_node_id),
				app_names: app_names.iter().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				max_webhooks: *max_webhooks,
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
			},
			lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRemoved { counterparty_node_id, app_name, request_id, .. } => LSPS5ClientEvent::WebhookRemoved {
				counterparty_node_id: Clone::clone(counterparty_node_id),
				app_name: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(app_name)) }),
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
			},
			lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRemovalFailed { counterparty_node_id, error, app_name, request_id, .. } => LSPS5ClientEvent::WebhookRemovalFailed {
				counterparty_node_id: Clone::clone(counterparty_node_id),
				error: crate::lightning_liquidity::lsps5::msgs::LSPS5Error::from_native(error),
				app_name: std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::LSPS5AppName { inner: std::sync::RwLock::new(Clone::clone(app_name)) }),
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS5ClientEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps5::event::LSPS5ClientEvent {
		match self {
			LSPS5ClientEvent::WebhookRegistered { counterparty_node_id, num_webhooks, max_webhooks, no_change, app_name, url, request_id, } => lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRegistered {
				counterparty_node_id: counterparty_node_id,
				num_webhooks: num_webhooks,
				max_webhooks: max_webhooks,
				no_change: no_change,
				app_name: { let inner_lock = app_name.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				url: { let inner_lock = url.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			LSPS5ClientEvent::WebhookRegistrationFailed { counterparty_node_id, error, app_name, url, request_id, } => lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRegistrationFailed {
				counterparty_node_id: counterparty_node_id,
				error: error.into_native(),
				app_name: { let inner_lock = app_name.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				url: { let inner_lock = url.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			LSPS5ClientEvent::WebhooksListed { counterparty_node_id, app_names, max_webhooks, request_id, } => lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhooksListed {
				counterparty_node_id: counterparty_node_id,
				app_names: app_names.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				max_webhooks: max_webhooks,
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			LSPS5ClientEvent::WebhookRemoved { counterparty_node_id, app_name, request_id, } => lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRemoved {
				counterparty_node_id: counterparty_node_id,
				app_name: { let inner_lock = app_name.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			LSPS5ClientEvent::WebhookRemovalFailed { counterparty_node_id, error, app_name, request_id, } => lightning_liquidity::lsps5::event::LSPS5ClientEvent::WebhookRemovalFailed {
				counterparty_node_id: counterparty_node_id,
				error: error.into_native(),
				app_name: { let inner_lock = app_name.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
		}
	}
}
