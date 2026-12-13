// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains bLIP-51 / LSPS1 event types

/// An event which an bLIP-51 / LSPS1 client should take some action in response to.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS1ClientEvent {
	/// A request previously issued via [`LSPS1ClientHandler::request_supported_options`]
	/// succeeded as the LSP returned the options it supports.
	///
	/// You must check whether LSP supports the parameters the client wants and then call
	/// [`LSPS1ClientHandler::create_order`] to place an order.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	SupportedOptionsReady {
		/// The identifier of the issued bLIP-51 / LSPS1 `get_info` request, as returned by
		/// [`LSPS1ClientHandler::request_supported_options`]
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP that provided this response.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// All options supported by the LSP.
		supported_options: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1Options>,
	},
	/// A request previously issued via [`LSPS1ClientHandler::request_supported_options`]
	/// failed as the LSP returned an error response.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`LSPS1ClientHandler::request_supported_options`]: crate::lsps1::client::LSPS1ClientHandler::request_supported_options
	SupportedOptionsRequestFailed {
		/// The identifier of the issued bLIP-51 / LSPS1 `get_info` request, as returned by
		/// [`LSPS1ClientHandler::request_supported_options`]
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP that provided this response.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The error that was returned.
		error: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>,
	},
	/// Confirmation from the LSP about the order created by the client.
	///
	/// When the payment is confirmed, the LSP will open a channel to you
	/// with the below agreed upon parameters.
	///
	/// You must pay the invoice or onchain address if you want to continue and then
	/// call [`LSPS1ClientHandler::check_order_status`] with the order id
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OrderCreated {
		/// The identifier of the issued bLIP-51 / LSPS1 `create_order` request, as returned by
		/// [`LSPS1ClientHandler::create_order`]
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The id of the channel order.
		order_id: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>,
		/// The order created by client and approved by LSP.
		order: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>,
		/// The details regarding payment of the order
		payment: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo>,
		/// The details regarding state of the channel ordered.
		channel: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo>>,
	},
	/// Information from the LSP about the status of a previously created order.
	///
	/// Will be emitted in response to calling [`LSPS1ClientHandler::check_order_status`].
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`LSPS1ClientHandler::check_order_status`]: crate::lsps1::client::LSPS1ClientHandler::check_order_status
	OrderStatus {
		/// The identifier of the issued bLIP-51 / LSPS1 `get_order` request, as returned by
		/// [`LSPS1ClientHandler::check_order_status`]
		///
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The id of the channel order.
		order_id: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId>,
		/// The order created by client and approved by LSP.
		order: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>,
		/// The details regarding payment of the order
		payment: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo>,
		/// The details regarding state of the channel ordered.
		channel: Option<std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo>>,
	},
	/// A request previously issued via [`LSPS1ClientHandler::create_order`] or [`LSPS1ClientHandler::check_order_status`].
	/// failed as the LSP returned an error response.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	/// [`LSPS1ClientHandler::create_order`]: crate::lsps1::client::LSPS1ClientHandler::create_order
	///
	/// (documentation truncated - see the rust-lightning documentation)
	OrderRequestFailed {
		/// The identifier of the issued LSPS1 `create_order` or `get_order` request, as returned by
		///
		/// (documentation truncated - see the rust-lightning documentation)
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the LSP.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The error that was returned.
		error: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSResponseError>,
	},
}
impl LSPS1ClientEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::event::LSPS1ClientEvent) -> Self {
		match native {
			lightning_liquidity::lsps1::event::LSPS1ClientEvent::SupportedOptionsReady { request_id, counterparty_node_id, supported_options, .. } => LSPS1ClientEvent::SupportedOptionsReady {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				supported_options: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1Options { inner: std::sync::RwLock::new(Clone::clone(supported_options)) }),
			},
			lightning_liquidity::lsps1::event::LSPS1ClientEvent::SupportedOptionsRequestFailed { request_id, counterparty_node_id, error, .. } => LSPS1ClientEvent::SupportedOptionsRequestFailed {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				error: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(error)) }),
			},
			lightning_liquidity::lsps1::event::LSPS1ClientEvent::OrderCreated { request_id, counterparty_node_id, order_id, order, payment, channel, .. } => LSPS1ClientEvent::OrderCreated {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				order_id: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId { inner: std::sync::RwLock::new(Clone::clone(order_id)) }),
				order: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams { inner: std::sync::RwLock::new(Clone::clone(order)) }),
				payment: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo { inner: std::sync::RwLock::new(Clone::clone(payment)) }),
				channel: channel.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning_liquidity::lsps1::event::LSPS1ClientEvent::OrderStatus { request_id, counterparty_node_id, order_id, order, payment, channel, .. } => LSPS1ClientEvent::OrderStatus {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				order_id: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderId { inner: std::sync::RwLock::new(Clone::clone(order_id)) }),
				order: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams { inner: std::sync::RwLock::new(Clone::clone(order)) }),
				payment: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1PaymentInfo { inner: std::sync::RwLock::new(Clone::clone(payment)) }),
				channel: channel.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1ChannelInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })),
			},
			lightning_liquidity::lsps1::event::LSPS1ClientEvent::OrderRequestFailed { request_id, counterparty_node_id, error, .. } => LSPS1ClientEvent::OrderRequestFailed {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				error: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSResponseError { inner: std::sync::RwLock::new(Clone::clone(error)) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS1ClientEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps1::event::LSPS1ClientEvent {
		match self {
			LSPS1ClientEvent::SupportedOptionsReady { request_id, counterparty_node_id, supported_options, } => lightning_liquidity::lsps1::event::LSPS1ClientEvent::SupportedOptionsReady {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				supported_options: { let inner_lock = supported_options.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			LSPS1ClientEvent::SupportedOptionsRequestFailed { request_id, counterparty_node_id, error, } => lightning_liquidity::lsps1::event::LSPS1ClientEvent::SupportedOptionsRequestFailed {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				error: { let inner_lock = error.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
			LSPS1ClientEvent::OrderCreated { request_id, counterparty_node_id, order_id, order, payment, channel, } => lightning_liquidity::lsps1::event::LSPS1ClientEvent::OrderCreated {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				order_id: { let inner_lock = order_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				order: { let inner_lock = order.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				payment: { let inner_lock = payment.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				channel: channel.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
			LSPS1ClientEvent::OrderStatus { request_id, counterparty_node_id, order_id, order, payment, channel, } => lightning_liquidity::lsps1::event::LSPS1ClientEvent::OrderStatus {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				order_id: { let inner_lock = order_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				order: { let inner_lock = order.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				payment: { let inner_lock = payment.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				channel: channel.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			},
			LSPS1ClientEvent::OrderRequestFailed { request_id, counterparty_node_id, error, } => lightning_liquidity::lsps1::event::LSPS1ClientEvent::OrderRequestFailed {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				error: { let inner_lock = error.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
		}
	}
}

/// An event which an LSPS1 server should take some action in response to.
#[derive(Clone, uniffi::Enum)]
pub enum LSPS1ServiceEvent {
	/// A client has selected the parameters to use from the supported options of the LSP
	/// and would like to open a channel with the given payment parameters.
	///
	/// You must call [`LSPS1ServiceHandler::send_payment_details`] to
	/// send order parameters including the details regarding the
	/// payment and order id for this order for the client.
	///
	/// You should call [`LSPS1ServiceHandler::invalid_token_provided`] if the token provided as
	/// part of the order parameters is invalid.
	///
	/// **Note: ** This event will *not* be persisted across restarts.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	RequestForPaymentDetails {
		/// An identifier that must be passed to [`LSPS1ServiceHandler::send_payment_details`].
		///
		/// [`LSPS1ServiceHandler::send_payment_details`]: crate::lsps1::service::LSPS1ServiceHandler::send_payment_details
		request_id: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSRequestId>,
		/// The node id of the client making the information request.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The order requested by the client.
		order: std::sync::Arc<crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams>,
		/// The address we need to send onchain refunds to in case channel opening fails.
		///
		/// If this is `None` and you *require* onchain payment, you should call
		/// [`LSPS1ServiceHandler::onchain_payments_required`] to reject the request.
		///
		/// [`LSPS1ServiceHandler::onchain_payments_required`]: crate::lsps1::service::LSPS1ServiceHandler::onchain_payments_required
		refund_onchain_address: Option<bitcoin::Address>,
	},
}
impl LSPS1ServiceEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning_liquidity::lsps1::event::LSPS1ServiceEvent) -> Self {
		match native {
			lightning_liquidity::lsps1::event::LSPS1ServiceEvent::RequestForPaymentDetails { request_id, counterparty_node_id, order, refund_onchain_address, .. } => LSPS1ServiceEvent::RequestForPaymentDetails {
				request_id: std::sync::Arc::new(crate::lightning_liquidity::lsps0::ser::LSPSRequestId { inner: std::sync::RwLock::new(Clone::clone(request_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				order: std::sync::Arc::new(crate::lightning_liquidity::lsps1::msgs::LSPS1OrderParams { inner: std::sync::RwLock::new(Clone::clone(order)) }),
				refund_onchain_address: refund_onchain_address.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of LSPS1ServiceEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning_liquidity::lsps1::event::LSPS1ServiceEvent {
		match self {
			LSPS1ServiceEvent::RequestForPaymentDetails { request_id, counterparty_node_id, order, refund_onchain_address, } => lightning_liquidity::lsps1::event::LSPS1ServiceEvent::RequestForPaymentDetails {
				request_id: { let inner_lock = request_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				order: { let inner_lock = order.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				refund_onchain_address: refund_onchain_address.map(|inner_arg| inner_arg),
			},
		}
	}
}
