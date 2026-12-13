// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains bLIP-52 / LSPS2 event types

/// An event which an LSPS2 client should take some action in response to.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS2ClientEvent {
	/// Information from the LSP about their current fee rates and channel parameters.
	///
	/// You must call [`LSPS2ClientHandler::select_opening_params`] with the fee parameter
	/// you want to use if you wish to proceed opening a channel.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`LSPS2ClientHandler::select_opening_params`]: crate::lsps2::client::LSPS2ClientHandler::select_opening_params
	OpeningParametersReady {
		/// The identifier of the issued bLIP-52 / LSPS2 `get_info` request, as returned by
		/// [`LSPS2ClientHandler::request_opening_params`]
		///
		/// This can be used to track which request this event corresponds to.
		///
		/// [`LSPS2ClientHandler::request_opening_params`]: crate::lsps2::client::LSPS2ClientHandler::request_opening_params
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP that provided this response.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The menu of fee parameters the LSP is offering at this time.
		/// You must select one of these if you wish to proceed.
		opening_fee_params_menu: Vec<std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>>,
	},
	/// Provides the necessary information to generate a payable invoice that then may be given to
	/// the payer.
	///
	/// When the invoice is paid, the LSP will open a channel with the previously agreed upon
	/// parameters to you.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	InvoiceParametersReady {
		/// The identifier of the issued bLIP-52 / LSPS2 `buy` request, as returned by
		/// [`LSPS2ClientHandler::select_opening_params`].
		///
		/// This can be used to track which request this event corresponds to.
		///
		/// [`LSPS2ClientHandler::select_opening_params`]: crate::lsps2::client::LSPS2ClientHandler::select_opening_params
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The intercept short channel id to use in the route hint.
		intercept_scid: u64,
		/// The `cltv_expiry_delta` to use in the route hint.
		cltv_expiry_delta: u32,
		/// The initial payment size you specified.
		payment_size_msat: Option<u64>,
	},
	/// A request previously issued via [`LSPS2ClientHandler::request_opening_params`]
	/// failed as the LSP returned an error response.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`LSPS2ClientHandler::request_opening_params`]: crate::lsps2::client::LSPS2ClientHandler::request_opening_params
	GetInfoFailed {
		/// The identifier of the issued LSPS2 `get_info` request, as returned by
		/// [`LSPS2ClientHandler::request_opening_params`].
		///
		/// This can be used to track which request this event corresponds to.
		///
		/// [`LSPS2ClientHandler::request_opening_params`]: crate::lsps2::client::LSPS2ClientHandler::request_opening_params
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The error that was returned.
		error: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>,
	},
	/// A request previously issued via [`LSPS2ClientHandler::select_opening_params`]
	/// failed as the LSP returned an error response.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`LSPS2ClientHandler::select_opening_params`]: crate::lsps2::client::LSPS2ClientHandler::select_opening_params
	BuyRequestFailed {
		/// The identifier of the issued LSPS2 `buy` request, as returned by
		/// [`LSPS2ClientHandler::select_opening_params`].
		///
		/// This can be used to track which request this event corresponds to.
		///
		/// [`LSPS2ClientHandler::select_opening_params`]: crate::lsps2::client::LSPS2ClientHandler::select_opening_params
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The error that was returned.
		error: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>,
	},
}
impl LSPS2ClientEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps2::event::LSPS2ClientEvent) -> Self {
		match native {
			lightning_liquidity::lsps2::event::LSPS2ClientEvent::OpeningParametersReady { request_id, counterparty_node_id, opening_fee_params_menu, .. } => LSPS2ClientEvent::OpeningParametersReady {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				opening_fee_params_menu: opening_fee_params_menu.iter().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
			},
			lightning_liquidity::lsps2::event::LSPS2ClientEvent::InvoiceParametersReady { request_id, counterparty_node_id, intercept_scid, cltv_expiry_delta, payment_size_msat, .. } => LSPS2ClientEvent::InvoiceParametersReady {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				intercept_scid: *intercept_scid,
				cltv_expiry_delta: *cltv_expiry_delta,
				payment_size_msat: payment_size_msat.as_ref().map(|inner_val| *inner_val),
			},
			lightning_liquidity::lsps2::event::LSPS2ClientEvent::GetInfoFailed { request_id, counterparty_node_id, error, .. } => LSPS2ClientEvent::GetInfoFailed {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				error: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(error)) }),
			},
			lightning_liquidity::lsps2::event::LSPS2ClientEvent::BuyRequestFailed { request_id, counterparty_node_id, error, .. } => LSPS2ClientEvent::BuyRequestFailed {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				error: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(error)) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS2ClientEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps2::event::LSPS2ClientEvent {
		match self {
			LSPS2ClientEvent::OpeningParametersReady { request_id, counterparty_node_id, opening_fee_params_menu, } => lightning_liquidity::lsps2::event::LSPS2ClientEvent::OpeningParametersReady {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				opening_fee_params_menu: opening_fee_params_menu.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			},
			LSPS2ClientEvent::InvoiceParametersReady { request_id, counterparty_node_id, intercept_scid, cltv_expiry_delta, payment_size_msat, } => lightning_liquidity::lsps2::event::LSPS2ClientEvent::InvoiceParametersReady {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				intercept_scid: intercept_scid,
				cltv_expiry_delta: cltv_expiry_delta,
				payment_size_msat: payment_size_msat.map(|inner_arg| inner_arg),
			},
			LSPS2ClientEvent::GetInfoFailed { request_id, counterparty_node_id, error, } => lightning_liquidity::lsps2::event::LSPS2ClientEvent::GetInfoFailed {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				error: { let inner_lock = error.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			LSPS2ClientEvent::BuyRequestFailed { request_id, counterparty_node_id, error, } => lightning_liquidity::lsps2::event::LSPS2ClientEvent::BuyRequestFailed {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				error: { let inner_lock = error.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
		}
	}
}

/// An event which an bLIP-52 / LSPS2 server should take some action in response to.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS2ServiceEvent {
	/// A request from a client for information about JIT Channel parameters.
	///
	/// You must calculate the parameters for this client and pass them to
	/// [`LSPS2ServiceHandler::opening_fee_params_generated`].
	///
	/// If an unrecognized or stale token is provided you can use
	/// `[LSPS2ServiceHandler::invalid_token_provided`] to error the request.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`LSPS2ServiceHandler::opening_fee_params_generated`]: crate::lsps2::service::LSPS2ServiceHandler::opening_fee_params_generated
	///
	/// (documentation truncated - see the rust-lightning documentation)
	GetInfo {
		/// An identifier that must be passed to [`LSPS2ServiceHandler::opening_fee_params_generated`].
		///
		/// [`LSPS2ServiceHandler::opening_fee_params_generated`]: crate::lsps2::service::LSPS2ServiceHandler::opening_fee_params_generated
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the client making the information request.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// An optional token that can be used as an API key, coupon code, etc.
		token: Option<String>,
	},
	/// A client has selected a opening fee parameter to use and would like to
	/// purchase a channel with an optional initial payment size.
	///
	/// If `payment_size_msat` is [`Option::Some`] then the payer is allowed to use MPP.
	/// If `payment_size_msat` is [`Option::None`] then the payer cannot use MPP.
	///
	/// You must generate a `cltv_expiry_delta` and obtain an intercept scid using
	/// [`ChannelManager::get_intercept_scid`] for them to use and then call
	/// [`LSPS2ServiceHandler::invoice_parameters_generated`].
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	BuyRequest {
		/// An identifier that must be passed into [`LSPS2ServiceHandler::invoice_parameters_generated`].
		///
		/// [`LSPS2ServiceHandler::invoice_parameters_generated`]: crate::lsps2::service::LSPS2ServiceHandler::invoice_parameters_generated
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The client node id that is making this request.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The channel parameters they have selected.
		opening_fee_params: std::sync::Arc<crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams>,
		/// The size of the initial payment they would like to receive.
		payment_size_msat: Option<u64>,
	},
	/// You should open a channel using [`ChannelManager::create_channel`].
	///
	/// You must ensure the client's `to_self_delay` does not exceed the maximum agreed upon in
	/// the selected opening fee parameters. To do so, set
	/// [`override_config.channel_handshake_limits.their_to_self_delay`] to the minimum of
	/// `max_client_to_self_delay` and any stricter limit of your own (in `u32` arithmetic to
	/// avoid truncation) before calling [`ChannelManager::create_channel`].
	///
	/// **Note: ** As this event is persisted and might get replayed after restart, you'll need to
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OpenChannel {
		/// The node to open channel with.
		their_network_key: bitcoin::secp256k1::PublicKey,
		/// The amount to forward after fees.
		amt_to_forward_msat: u64,
		/// The fee earned for opening the channel.
		opening_fee_msat: u64,
		/// A user specified id used to track channel open.
		user_channel_id: u128,
		/// The intercept short channel id to use in the route hint.
		intercept_scid: u64,
		/// The maximum number of blocks the client is allowed to set its `to_self_delay`
		/// parameter to, as agreed upon in the selected opening fee parameters.
		///
		/// This is [`Option::None`] for events that were persisted before this field was
		/// introduced in 0.4.
		max_client_to_self_delay: Option<u32>,
	},
}
impl LSPS2ServiceEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps2::event::LSPS2ServiceEvent) -> Self {
		match native {
			lightning_liquidity::lsps2::event::LSPS2ServiceEvent::GetInfo { request_id, counterparty_node_id, token, .. } => LSPS2ServiceEvent::GetInfo {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				token: token.as_ref().map(|inner_val| inner_val.clone()),
			},
			lightning_liquidity::lsps2::event::LSPS2ServiceEvent::BuyRequest { request_id, counterparty_node_id, opening_fee_params, payment_size_msat, .. } => LSPS2ServiceEvent::BuyRequest {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				opening_fee_params: std::sync::Arc::new(crate::lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams { inner: std::sync::RwLock::new(Clone::clone(opening_fee_params)) }),
				payment_size_msat: payment_size_msat.as_ref().map(|inner_val| *inner_val),
			},
			lightning_liquidity::lsps2::event::LSPS2ServiceEvent::OpenChannel { their_network_key, amt_to_forward_msat, opening_fee_msat, user_channel_id, intercept_scid, max_client_to_self_delay, .. } => LSPS2ServiceEvent::OpenChannel {
				their_network_key: Clone::clone(their_network_key),
				amt_to_forward_msat: *amt_to_forward_msat,
				opening_fee_msat: *opening_fee_msat,
				user_channel_id: *user_channel_id,
				intercept_scid: *intercept_scid,
				max_client_to_self_delay: max_client_to_self_delay.as_ref().map(|inner_val| *inner_val),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS2ServiceEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps2::event::LSPS2ServiceEvent {
		match self {
			LSPS2ServiceEvent::GetInfo { request_id, counterparty_node_id, token, } => lightning_liquidity::lsps2::event::LSPS2ServiceEvent::GetInfo {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				token: token.map(|inner_arg| inner_arg),
			},
			LSPS2ServiceEvent::BuyRequest { request_id, counterparty_node_id, opening_fee_params, payment_size_msat, } => lightning_liquidity::lsps2::event::LSPS2ServiceEvent::BuyRequest {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				opening_fee_params: { let inner_lock = opening_fee_params.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				payment_size_msat: payment_size_msat.map(|inner_arg| inner_arg),
			},
			LSPS2ServiceEvent::OpenChannel { their_network_key, amt_to_forward_msat, opening_fee_msat, user_channel_id, intercept_scid, max_client_to_self_delay, } => lightning_liquidity::lsps2::event::LSPS2ServiceEvent::OpenChannel {
				their_network_key: their_network_key,
				amt_to_forward_msat: amt_to_forward_msat,
				opening_fee_msat: opening_fee_msat,
				user_channel_id: user_channel_id,
				intercept_scid: intercept_scid,
				max_client_to_self_delay: max_client_to_self_delay.map(|inner_arg| inner_arg),
			},
		}
	}
}

/// Serialize the LSPS2ServiceEvent into a byte array which can be read by lsps2_service_event_read
#[uniffi::export]
pub fn lsps2_service_event_write(obj: crate::lightning_liquidity::lsps2::event::LSPS2ServiceEvent) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a LSPS2ServiceEvent from a byte array, created by lsps2_service_event_write
#[uniffi::export]
pub fn lsps2_service_event_read(ser: Vec<u8>) -> Result<crate::lightning_liquidity::lsps2::event::LSPS2ServiceEvent, crate::lightning::ln::msgs::DecodeError> {
	match <lightning_liquidity::lsps2::event::LSPS2ServiceEvent as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning_liquidity::lsps2::event::LSPS2ServiceEvent::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}
