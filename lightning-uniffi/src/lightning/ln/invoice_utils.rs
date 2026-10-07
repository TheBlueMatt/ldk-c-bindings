// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Convenient utilities to create an invoice.

/// Utility to create an invoice that can be paid to one of multiple nodes, or a \"phantom invoice.\"
/// See [`PhantomKeysManager`] for more information on phantom node payments.
///
/// `phantom_route_hints` parameter:
/// * Contains channel info for all nodes participating in the phantom invoice
/// * Entries are retrieved from a call to [`ChannelManager::get_phantom_route_hints`] on each
///   participating node
/// * It is fine to cache `phantom_route_hints` and reuse it across invoices, as long as the data is
///   updated when a channel becomes disabled or closes
/// * Note that if too many channels are included in [`PhantomRouteHints::channels`], the invoice
///   may be too long for QR code scanning. To fix this, `PhantomRouteHints::channels` may be pared
///   down
///
/// `payment_hash` can be specified if you have a specific need for a custom payment hash (see the difference
/// between [`ChannelManager::create_inbound_payment`] and [`ChannelManager::create_inbound_payment_for_hash`]).
/// If `None` is provided for `payment_hash`, then one will be created.
///
/// `invoice_expiry_delta_secs` describes the number of seconds that the invoice is valid for
/// in excess of the current time.
///
/// `duration_since_epoch` is the current time since epoch in seconds.
///
/// You can specify a custom `min_final_cltv_expiry_delta`, or let LDK default it to
/// [`MIN_FINAL_CLTV_EXPIRY_DELTA`]. The provided expiry must be at least [`MIN_FINAL_CLTV_EXPIRY_DELTA`] - 3.
///
/// (documentation truncated - see the rust-lightning documentation)
#[uniffi::export]
pub fn create_phantom_invoice(amt_msat: Option<u64>, payment_hash: Option<lightning_types::payment::PaymentHash>, description: String, invoice_expiry_delta_secs: u32, phantom_route_hints: Vec<std::sync::Arc<crate::lightning::ln::channelmanager::PhantomRouteHints>>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, network: crate::lightning_invoice::Currency, min_final_cltv_expiry_delta: Option<u16>, duration_since_epoch: std::time::Duration) -> Result<std::sync::Arc<crate::lightning_invoice::Bolt11Invoice>, crate::LdkError> {
	let mut ret = lightning::ln::invoice_utils::create_phantom_invoice(amt_msat.map(|inner_arg| inner_arg), payment_hash.map(|inner_arg| inner_arg), description, invoice_expiry_delta_secs, phantom_route_hints.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }), network.into_native(), min_final_cltv_expiry_delta.map(|inner_arg| inner_arg), duration_since_epoch);
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning_invoice::Bolt11Invoice { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
	}
}

/// Utility to create an invoice that can be paid to one of multiple nodes, or a \"phantom invoice.\"
/// See [`PhantomKeysManager`] for more information on phantom node payments.
///
/// `phantom_route_hints` parameter:
/// * Contains channel info for all nodes participating in the phantom invoice
/// * Entries are retrieved from a call to [`ChannelManager::get_phantom_route_hints`] on each
///   participating node
/// * It is fine to cache `phantom_route_hints` and reuse it across invoices, as long as the data is
///   updated when a channel becomes disabled or closes
/// * Note that the route hints generated from `phantom_route_hints` will be limited to a maximum
///   of 3 hints to ensure that the invoice can be scanned in a QR code. These hints are selected
///   in the order that the nodes in `PhantomRouteHints` are specified, selecting one hint per node
///   until the maximum is hit. Callers may provide as many `PhantomRouteHints::channels` as
///   desired, but note that some nodes will be trimmed if more than 3 nodes are provided.
///
/// `description_hash` is a SHA-256 hash of the description text
///
/// `payment_hash` can be specified if you have a specific need for a custom payment hash (see the difference
/// between [`ChannelManager::create_inbound_payment`] and [`ChannelManager::create_inbound_payment_for_hash`]).
/// If `None` is provided for `payment_hash`, then one will be created.
///
///
/// (documentation truncated - see the rust-lightning documentation)
#[uniffi::export]
pub fn create_phantom_invoice_with_description_hash(amt_msat: Option<u64>, payment_hash: Option<lightning_types::payment::PaymentHash>, invoice_expiry_delta_secs: u32, description_hash: std::sync::Arc<crate::lightning_invoice::Sha256>, phantom_route_hints: Vec<std::sync::Arc<crate::lightning::ln::channelmanager::PhantomRouteHints>>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, network: crate::lightning_invoice::Currency, min_final_cltv_expiry_delta: Option<u16>, duration_since_epoch: std::time::Duration) -> Result<std::sync::Arc<crate::lightning_invoice::Bolt11Invoice>, crate::LdkError> {
	let mut ret = lightning::ln::invoice_utils::create_phantom_invoice_with_description_hash(amt_msat.map(|inner_arg| inner_arg), payment_hash.map(|inner_arg| inner_arg), invoice_expiry_delta_secs, { let inner_lock = description_hash.inner.read().unwrap(); Clone::clone(&*inner_lock) }, phantom_route_hints.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }), network.into_native(), min_final_cltv_expiry_delta.map(|inner_arg| inner_arg), duration_since_epoch);
	match ret {
		Ok(res) => Ok(std::sync::Arc::new(crate::lightning_invoice::Bolt11Invoice { inner: std::sync::RwLock::new(res) })),
		Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
	}
}
