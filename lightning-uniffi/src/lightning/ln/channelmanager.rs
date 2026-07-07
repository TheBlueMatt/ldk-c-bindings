// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! The top-level channel management and payment tracking stuff lives here.
//!
//! The [`ChannelManager`] is the main chunk of logic implementing the lightning protocol and is
//! responsible for tracking which channels are open, HTLCs are in flight and reestablishing those
//! upon reconnect to the relevant peer(s).
//!
//! It does not manage routing logic (see [`Router`] for that) nor does it manage constructing
//! on-chain transactions (it only monitors the chain to watch for any force-closes that might
//! imply it needs to fail HTLCs/payments/channels it manages).

/// Information about where a received HTLC('s onion) has indicated the HTLC should go.
#[derive(uniffi::Object)]
pub struct PendingHTLCRouting {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channelmanager::PendingHTLCRouting>,
}
#[uniffi::export]
impl PendingHTLCRouting {
	/// Serialize the PendingHTLCRouting object into a byte array which can be read by PendingHTLCRouting::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PendingHTLCRouting from a byte array, created by PendingHTLCRouting::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::PendingHTLCRouting as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PendingHTLCRouting { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the name of this value's current enum variant
	pub fn variant_name(&self) -> String {
		match &*self.inner.read().unwrap() {
			lightning::ln::channelmanager::PendingHTLCRouting::Forward { .. } => "Forward".to_owned(),
			lightning::ln::channelmanager::PendingHTLCRouting::TrampolineForward { .. } => "TrampolineForward".to_owned(),
			lightning::ln::channelmanager::PendingHTLCRouting::Receive { .. } => "Receive".to_owned(),
			lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { .. } => "ReceiveKeysend".to_owned(),
			#[allow(unreachable_patterns)]
			_ => "Unknown".to_owned(),
		}
	}
	/// Returns the onion_packet of a Forward, or None for other variants
	pub fn forward_onion_packet(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::OnionPacket>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Forward { onion_packet, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::msgs::OnionPacket { inner: std::sync::RwLock::new(Clone::clone(onion_packet)) }))
		} else { None }
	}
	/// Returns the short_channel_id of a Forward, or None for other variants
	pub fn forward_short_channel_id(&self) -> Option<u64> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Forward { short_channel_id, .. } = &*self.inner.read().unwrap() {
			Some(*short_channel_id)
		} else { None }
	}
	/// Returns the blinded of a Forward, or None for other variants
	pub fn forward_blinded(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::channelmanager::BlindedForward>>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Forward { blinded, .. } = &*self.inner.read().unwrap() {
			Some(blinded.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channelmanager::BlindedForward { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the incoming_cltv_expiry of a Forward, or None for other variants
	pub fn forward_incoming_cltv_expiry(&self) -> Option<Option<u32>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Forward { incoming_cltv_expiry, .. } = &*self.inner.read().unwrap() {
			Some(incoming_cltv_expiry.as_ref().map(|inner_val| *inner_val))
		} else { None }
	}
	/// Returns the incoming_shared_secret of a TrampolineForward, or None for other variants
	pub fn trampoline_forward_incoming_shared_secret(&self) -> Option<Vec<u8>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::TrampolineForward { incoming_shared_secret, .. } = &*self.inner.read().unwrap() {
			Some(incoming_shared_secret.to_vec())
		} else { None }
	}
	/// Returns the onion_packet of a TrampolineForward, or None for other variants
	pub fn trampoline_forward_onion_packet(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::TrampolineOnionPacket>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::TrampolineForward { onion_packet, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::msgs::TrampolineOnionPacket { inner: std::sync::RwLock::new(Clone::clone(onion_packet)) }))
		} else { None }
	}
	/// Returns the node_id of a TrampolineForward, or None for other variants
	pub fn trampoline_forward_node_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::TrampolineForward { node_id, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(node_id))
		} else { None }
	}
	/// Returns the blinded of a TrampolineForward, or None for other variants
	pub fn trampoline_forward_blinded(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::channelmanager::BlindedForward>>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::TrampolineForward { blinded, .. } = &*self.inner.read().unwrap() {
			Some(blinded.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channelmanager::BlindedForward { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the incoming_cltv_expiry of a TrampolineForward, or None for other variants
	pub fn trampoline_forward_incoming_cltv_expiry(&self) -> Option<u32> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::TrampolineForward { incoming_cltv_expiry, .. } = &*self.inner.read().unwrap() {
			Some(*incoming_cltv_expiry)
		} else { None }
	}
	/// Returns the payment_data of a Receive, or None for other variants
	pub fn receive_payment_data(&self) -> Option<std::sync::Arc<crate::lightning::ln::msgs::FinalOnionHopData>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Receive { payment_data, .. } = &*self.inner.read().unwrap() {
			Some(std::sync::Arc::new(crate::lightning::ln::msgs::FinalOnionHopData { inner: std::sync::RwLock::new(Clone::clone(payment_data)) }))
		} else { None }
	}
	/// Returns the payment_metadata of a Receive, or None for other variants
	pub fn receive_payment_metadata(&self) -> Option<Option<Vec<u8>>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Receive { payment_metadata, .. } = &*self.inner.read().unwrap() {
			Some(payment_metadata.as_ref().map(|inner_val| inner_val.clone()))
		} else { None }
	}
	/// Returns the payment_context of a Receive, or None for other variants
	pub fn receive_payment_context(&self) -> Option<Option<crate::lightning::blinded_path::payment::PaymentContext>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Receive { payment_context, .. } = &*self.inner.read().unwrap() {
			Some(payment_context.as_ref().map(|inner_val| crate::lightning::blinded_path::payment::PaymentContext::from_native(inner_val)))
		} else { None }
	}
	/// Returns the incoming_cltv_expiry of a Receive, or None for other variants
	pub fn receive_incoming_cltv_expiry(&self) -> Option<u32> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Receive { incoming_cltv_expiry, .. } = &*self.inner.read().unwrap() {
			Some(*incoming_cltv_expiry)
		} else { None }
	}
	/// Returns the phantom_shared_secret of a Receive, or None for other variants
	pub fn receive_phantom_shared_secret(&self) -> Option<Option<Vec<u8>>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Receive { phantom_shared_secret, .. } = &*self.inner.read().unwrap() {
			Some(phantom_shared_secret.as_ref().map(|inner_val| inner_val.to_vec()))
		} else { None }
	}
	/// Returns the custom_tlvs of a Receive, or None for other variants
	pub fn receive_custom_tlvs(&self) -> Option<Vec<crate::tuples::TupleU64Bytes>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Receive { custom_tlvs, .. } = &*self.inner.read().unwrap() {
			Some(custom_tlvs.iter().map(|inner_val| crate::tuples::TupleU64Bytes { a: *(&(inner_val).0), b: (&(inner_val).1).clone(), }).collect())
		} else { None }
	}
	/// Returns the requires_blinded_error of a Receive, or None for other variants
	pub fn receive_requires_blinded_error(&self) -> Option<bool> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::Receive { requires_blinded_error, .. } = &*self.inner.read().unwrap() {
			Some(*requires_blinded_error)
		} else { None }
	}
	/// Returns the payment_data of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_payment_data(&self) -> Option<Option<std::sync::Arc<crate::lightning::ln::msgs::FinalOnionHopData>>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { payment_data, .. } = &*self.inner.read().unwrap() {
			Some(payment_data.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::msgs::FinalOnionHopData { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the payment_preimage of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_payment_preimage(&self) -> Option<lightning_types::payment::PaymentPreimage> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { payment_preimage, .. } = &*self.inner.read().unwrap() {
			Some(Clone::clone(payment_preimage))
		} else { None }
	}
	/// Returns the payment_metadata of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_payment_metadata(&self) -> Option<Option<Vec<u8>>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { payment_metadata, .. } = &*self.inner.read().unwrap() {
			Some(payment_metadata.as_ref().map(|inner_val| inner_val.clone()))
		} else { None }
	}
	/// Returns the incoming_cltv_expiry of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_incoming_cltv_expiry(&self) -> Option<u32> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { incoming_cltv_expiry, .. } = &*self.inner.read().unwrap() {
			Some(*incoming_cltv_expiry)
		} else { None }
	}
	/// Returns the custom_tlvs of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_custom_tlvs(&self) -> Option<Vec<crate::tuples::TupleU64Bytes>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { custom_tlvs, .. } = &*self.inner.read().unwrap() {
			Some(custom_tlvs.iter().map(|inner_val| crate::tuples::TupleU64Bytes { a: *(&(inner_val).0), b: (&(inner_val).1).clone(), }).collect())
		} else { None }
	}
	/// Returns the requires_blinded_error of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_requires_blinded_error(&self) -> Option<bool> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { requires_blinded_error, .. } = &*self.inner.read().unwrap() {
			Some(*requires_blinded_error)
		} else { None }
	}
	/// Returns the has_recipient_created_payment_secret of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_has_recipient_created_payment_secret(&self) -> Option<bool> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { has_recipient_created_payment_secret, .. } = &*self.inner.read().unwrap() {
			Some(*has_recipient_created_payment_secret)
		} else { None }
	}
	/// Returns the invoice_request of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_invoice_request(&self) -> Option<Option<std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { invoice_request, .. } = &*self.inner.read().unwrap() {
			Some(invoice_request.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequest { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })))
		} else { None }
	}
	/// Returns the payment_context of a ReceiveKeysend, or None for other variants
	pub fn receive_keysend_payment_context(&self) -> Option<Option<crate::lightning::blinded_path::payment::PaymentContext>> {
		if let lightning::ln::channelmanager::PendingHTLCRouting::ReceiveKeysend { payment_context, .. } = &*self.inner.read().unwrap() {
			Some(payment_context.as_ref().map(|inner_val| crate::lightning::blinded_path::payment::PaymentContext::from_native(inner_val)))
		} else { None }
	}
}

/// Information used to forward or fail this HTLC that is being forwarded within a blinded path.
#[derive(uniffi::Object)]
pub struct BlindedForward {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channelmanager::BlindedForward>,
}
#[uniffi::export]
impl BlindedForward {
	/// Constructs a new BlindedForward given each field
	#[uniffi::constructor]
	pub fn new(inbound_blinding_point_arg: bitcoin::secp256k1::PublicKey, failure_arg: crate::lightning::ln::channelmanager::BlindedFailure, next_blinding_override_arg: Option<bitcoin::secp256k1::PublicKey>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channelmanager::BlindedForward {
			inbound_blinding_point: inbound_blinding_point_arg,
			failure: failure_arg.into_native(),
			next_blinding_override: next_blinding_override_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the BlindedForward object into a byte array which can be read by BlindedForward::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlindedForward from a byte array, created by BlindedForward::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::BlindedForward as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BlindedForward { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The `blinding_point` that was set in the inbound [`msgs::UpdateAddHTLC`], or in the inbound
	/// onion payload if we're the introduction node. Useful for calculating the next hop's
	/// [`msgs::UpdateAddHTLC::blinding_point`].
	pub fn get_inbound_blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.inbound_blinding_point;
		Clone::clone(inner_val)
	}
	/// The `blinding_point` that was set in the inbound [`msgs::UpdateAddHTLC`], or in the inbound
	/// onion payload if we're the introduction node. Useful for calculating the next hop's
	/// [`msgs::UpdateAddHTLC::blinding_point`].
	pub fn set_inbound_blinding_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().inbound_blinding_point = val;
	}
	/// If needed, this determines how this HTLC should be failed backwards, based on whether we are
	/// the introduction node.
	pub fn get_failure(&self) -> crate::lightning::ln::channelmanager::BlindedFailure {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.failure;
		crate::lightning::ln::channelmanager::BlindedFailure::from_native(inner_val)
	}
	/// If needed, this determines how this HTLC should be failed backwards, based on whether we are
	/// the introduction node.
	pub fn set_failure(&self, val: crate::lightning::ln::channelmanager::BlindedFailure) {
		self.inner.write().unwrap().failure = val.into_native();
	}
	/// Overrides the next hop's [`msgs::UpdateAddHTLC::blinding_point`]. Set if this HTLC is being
	/// forwarded within a [`BlindedPaymentPath`] that was concatenated to another blinded path that
	/// starts at the next hop.
	///
	/// [`BlindedPaymentPath`]: crate::blinded_path::payment::BlindedPaymentPath
	pub fn get_next_blinding_override(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.next_blinding_override;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Overrides the next hop's [`msgs::UpdateAddHTLC::blinding_point`]. Set if this HTLC is being
	/// forwarded within a [`BlindedPaymentPath`] that was concatenated to another blinded path that
	/// starts at the next hop.
	///
	/// [`BlindedPaymentPath`]: crate::blinded_path::payment::BlindedPaymentPath
	pub fn set_next_blinding_override(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().next_blinding_override = val.map(|inner_arg| inner_arg);
	}
}

/// Information about an incoming HTLC, including the [`PendingHTLCRouting`] describing where it
/// should go next.
#[derive(uniffi::Object)]
pub struct PendingHTLCInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channelmanager::PendingHTLCInfo>,
}
#[uniffi::export]
impl PendingHTLCInfo {
	/// Constructs a new PendingHTLCInfo given each field
	#[uniffi::constructor]
	pub fn new(routing_arg: std::sync::Arc<crate::lightning::ln::channelmanager::PendingHTLCRouting>, incoming_shared_secret_arg: Vec<u8>, payment_hash_arg: lightning_types::payment::PaymentHash, incoming_amt_msat_arg: Option<u64>, outgoing_amt_msat_arg: u64, outgoing_cltv_value_arg: u32, skimmed_fee_msat_arg: Option<u64>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: std::sync::RwLock::new(lightning::ln::channelmanager::PendingHTLCInfo {
			routing: { let inner_lock = routing_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			incoming_shared_secret: incoming_shared_secret_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
			payment_hash: payment_hash_arg,
			incoming_amt_msat: incoming_amt_msat_arg.map(|inner_arg| inner_arg),
			outgoing_amt_msat: outgoing_amt_msat_arg,
			outgoing_cltv_value: outgoing_cltv_value_arg,
			skimmed_fee_msat: skimmed_fee_msat_arg.map(|inner_arg| inner_arg),
		}) })
	}
	/// Serialize the PendingHTLCInfo object into a byte array which can be read by PendingHTLCInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PendingHTLCInfo from a byte array, created by PendingHTLCInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::PendingHTLCInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PendingHTLCInfo { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Further routing details based on whether the HTLC is being forwarded or received.
	pub fn get_routing(&self) -> std::sync::Arc<crate::lightning::ln::channelmanager::PendingHTLCRouting> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.routing;
		std::sync::Arc::new(crate::lightning::ln::channelmanager::PendingHTLCRouting { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Further routing details based on whether the HTLC is being forwarded or received.
	pub fn set_routing(&self, val: std::sync::Arc<crate::lightning::ln::channelmanager::PendingHTLCRouting>) {
		self.inner.write().unwrap().routing = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The onion shared secret we build with the sender used to decrypt the onion.
	///
	/// This is later used to encrypt failure packets in the event that the HTLC is failed.
	pub fn get_incoming_shared_secret(&self) -> Vec<u8> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.incoming_shared_secret;
		inner_val.to_vec()
	}
	/// The onion shared secret we build with the sender used to decrypt the onion.
	///
	/// This is later used to encrypt failure packets in the event that the HTLC is failed.
	pub fn set_incoming_shared_secret(&self, val: Vec<u8>) -> Result<(), crate::LdkError> {
		self.inner.write().unwrap().incoming_shared_secret = val.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?;
		Ok(())
	}
	/// Hash of the payment preimage, to lock the payment until the receiver releases the preimage.
	pub fn get_payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_hash;
		Clone::clone(inner_val)
	}
	/// Hash of the payment preimage, to lock the payment until the receiver releases the preimage.
	pub fn set_payment_hash(&self, val: lightning_types::payment::PaymentHash) {
		self.inner.write().unwrap().payment_hash = val;
	}
	/// Amount received in the incoming HTLC.
	///
	/// This field was added in LDK 0.0.113 and will be `None` for objects written by prior
	/// versions.
	pub fn get_incoming_amt_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.incoming_amt_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// Amount received in the incoming HTLC.
	///
	/// This field was added in LDK 0.0.113 and will be `None` for objects written by prior
	/// versions.
	pub fn set_incoming_amt_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().incoming_amt_msat = val.map(|inner_arg| inner_arg);
	}
	/// The amount the sender indicated should be forwarded on to the next hop or amount the sender
	/// intended for us to receive for received payments.
	///
	/// If the received amount is less than this for received payments, an intermediary hop has
	/// attempted to steal some of our funds and we should fail the HTLC (the sender should retry
	/// it along another path).
	///
	/// Because nodes can take less than their required fees, and because senders may wish to
	/// improve their own privacy, this amount may be less than [`Self::incoming_amt_msat`] for
	/// received payments. In such cases, recipients must handle this HTLC as if it had received
	/// [`Self::outgoing_amt_msat`].
	pub fn get_outgoing_amt_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.outgoing_amt_msat;
		*inner_val
	}
	/// The amount the sender indicated should be forwarded on to the next hop or amount the sender
	/// intended for us to receive for received payments.
	///
	/// If the received amount is less than this for received payments, an intermediary hop has
	/// attempted to steal some of our funds and we should fail the HTLC (the sender should retry
	/// it along another path).
	///
	/// Because nodes can take less than their required fees, and because senders may wish to
	/// improve their own privacy, this amount may be less than [`Self::incoming_amt_msat`] for
	/// received payments. In such cases, recipients must handle this HTLC as if it had received
	/// [`Self::outgoing_amt_msat`].
	pub fn set_outgoing_amt_msat(&self, val: u64) {
		self.inner.write().unwrap().outgoing_amt_msat = val;
	}
	/// The CLTV the sender has indicated we should set on the forwarded HTLC (or has indicated
	/// should have been set on the received HTLC for received payments).
	pub fn get_outgoing_cltv_value(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.outgoing_cltv_value;
		*inner_val
	}
	/// The CLTV the sender has indicated we should set on the forwarded HTLC (or has indicated
	/// should have been set on the received HTLC for received payments).
	pub fn set_outgoing_cltv_value(&self, val: u32) {
		self.inner.write().unwrap().outgoing_cltv_value = val;
	}
	/// The fee taken for this HTLC in addition to the standard protocol HTLC fees.
	///
	/// If this is a payment for forwarding, this is the fee we are taking before forwarding the
	/// HTLC.
	///
	/// If this is a received payment, this is the fee that our counterparty took.
	///
	/// This is used to allow LSPs to take fees as a part of payments, without the sender having to
	/// shoulder them.
	pub fn get_skimmed_fee_msat(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.skimmed_fee_msat;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The fee taken for this HTLC in addition to the standard protocol HTLC fees.
	///
	/// If this is a payment for forwarding, this is the fee we are taking before forwarding the
	/// HTLC.
	///
	/// If this is a received payment, this is the fee that our counterparty took.
	///
	/// This is used to allow LSPs to take fees as a part of payments, without the sender having to
	/// shoulder them.
	pub fn set_skimmed_fee_msat(&self, val: Option<u64>) {
		self.inner.write().unwrap().skimmed_fee_msat = val.map(|inner_arg| inner_arg);
	}
}

/// Whether this blinded HTLC is being failed backwards by the introduction node or a blinded node,
/// which determines the failure message that should be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum BlindedFailure {
	/// This HTLC is being failed backwards by the introduction node, and thus should be failed with
	/// [`msgs::UpdateFailHTLC`] and error code [`LocalHTLCFailureReason::InvalidOnionBlinding`].
	FromIntroductionNode,
	/// This HTLC is being failed backwards by a blinded node within the path, and thus should be
	/// failed with [`msgs::UpdateFailMalformedHTLC`] and error code
	/// [`LocalHTLCFailureReason::InvalidOnionBlinding`].
	FromBlindedNode,
}
impl BlindedFailure {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channelmanager::BlindedFailure) -> Self {
		match native {
			lightning::ln::channelmanager::BlindedFailure::FromIntroductionNode => BlindedFailure::FromIntroductionNode,
			lightning::ln::channelmanager::BlindedFailure::FromBlindedNode => BlindedFailure::FromBlindedNode,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of BlindedFailure are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::channelmanager::BlindedFailure {
		match self {
			BlindedFailure::FromIntroductionNode => lightning::ln::channelmanager::BlindedFailure::FromIntroductionNode,
			BlindedFailure::FromBlindedNode => lightning::ln::channelmanager::BlindedFailure::FromBlindedNode,
		}
	}
}

/// A trait defining behavior for creating and verifing the HMAC for authenticating a given data.
#[uniffi::export(with_foreign)]
pub trait Verification: Send + Sync {
	/// Constructs an HMAC to include in [`OffersContext`] for the data along with the given
	/// [`Nonce`].
	fn hmac_for_offer_payment(&self, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Vec<u8>;
	/// Authenticates the data using an HMAC and a [`Nonce`] taken from an [`OffersContext`].
	fn verify_for_offer_payment(&self, hmac: Vec<u8>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<(), crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of Verification,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct VerificationAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Verification>,
}
impl lightning::ln::channelmanager::Verification for VerificationAdapter {
	fn hmac_for_offer_payment(&self, nonce: lightning::offers::nonce::Nonce, expanded_key: &lightning::ln::inbound_payment::ExpandedKey) -> [u8; 32] {
		let mut ret = self.inner.hmac_for_offer_payment(std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: std::sync::RwLock::new(nonce) }), std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: std::sync::RwLock::new(Clone::clone(expanded_key)) }));
		TryInto::<[u8; 32]>::try_into(ret).expect("trait implementations must return the correct number of bytes")
	}
	fn verify_for_offer_payment(&self, hmac: [u8; 32], nonce: lightning::offers::nonce::Nonce, expanded_key: &lightning::ln::inbound_payment::ExpandedKey) -> Result<(), ()> {
		let mut ret = self.inner.verify_for_offer_payment(hmac.to_vec(), std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: std::sync::RwLock::new(nonce) }), std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: std::sync::RwLock::new(Clone::clone(expanded_key)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
}

/// Optional arguments to [`ChannelManager::pay_for_offer`]
///and [`ChannelManager::pay_for_offer_from_human_readable_name`]
/// .
///
/// These fields will often not need to be set, and the provided [`Self::default`] can be used.
#[derive(uniffi::Object)]
pub struct OptionalOfferPaymentParams {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channelmanager::OptionalOfferPaymentParams>,
}
#[uniffi::export]
impl OptionalOfferPaymentParams {
	/// Constructs a new OptionalOfferPaymentParams given each field
	#[uniffi::constructor]
	pub fn new(payer_note_arg: Option<String>, route_params_config_arg: std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig>, retry_strategy_arg: crate::lightning::ln::outbound_payment::Retry) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channelmanager::OptionalOfferPaymentParams {
			payer_note: payer_note_arg.map(|inner_arg| inner_arg),
			route_params_config: { let inner_lock = route_params_config_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			retry_strategy: retry_strategy_arg.into_native(),
		}) }
	}
	/// Constructs a OptionalOfferPaymentParams with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// A note that is communicated to the recipient about this payment via
	/// [`InvoiceRequest::payer_note`].
	pub fn get_payer_note(&self) -> Option<String> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payer_note;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
	/// A note that is communicated to the recipient about this payment via
	/// [`InvoiceRequest::payer_note`].
	pub fn set_payer_note(&self, val: Option<String>) {
		self.inner.write().unwrap().payer_note = val.map(|inner_arg| inner_arg);
	}
	/// Pathfinding options which tweak how the path is constructed to the recipient.
	pub fn get_route_params_config(&self) -> std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.route_params_config;
		std::sync::Arc::new(crate::lightning::routing::router::RouteParametersConfig { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Pathfinding options which tweak how the path is constructed to the recipient.
	pub fn set_route_params_config(&self, val: std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig>) {
		self.inner.write().unwrap().route_params_config = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The number of tries or time during which we'll retry this payment if some paths to the
	/// recipient fail.
	///
	/// Once the retry limit is reached, further path failures will not be retried and the payment
	/// will ultimately fail once all pending paths have failed (generating an
	/// [`Event::PaymentFailed`]).
	pub fn get_retry_strategy(&self) -> crate::lightning::ln::outbound_payment::Retry {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.retry_strategy;
		crate::lightning::ln::outbound_payment::Retry::from_native(inner_val)
	}
	/// The number of tries or time during which we'll retry this payment if some paths to the
	/// recipient fail.
	///
	/// Once the retry limit is reached, further path failures will not be retried and the payment
	/// will ultimately fail once all pending paths have failed (generating an
	/// [`Event::PaymentFailed`]).
	pub fn set_retry_strategy(&self, val: crate::lightning::ln::outbound_payment::Retry) {
		self.inner.write().unwrap().retry_strategy = val.into_native();
	}
}

/// This enum is used to specify which error data to send to peers when failing back an HTLC
/// using [`ChannelManager::fail_htlc_backwards_with_reason`].
///
/// For more info on failure codes, see <https://github.com/lightning/bolts/blob/master/04-onion-routing.md#failure-messages>.
#[derive(Clone, uniffi::Enum)]
pub enum FailureCode {
	/// We had a temporary error processing the payment. Useful if no other error codes fit
	/// and you want to indicate that the payer may want to retry.
	TemporaryNodeFailure,
	/// We have a required feature which was not in this onion. For example, you may require
	/// some additional metadata that was not provided with this payment.
	RequiredNodeFeatureMissing,
	/// You may wish to use this when a `payment_preimage` is unknown, or the CLTV expiry of
	/// the HTLC is too close to the current block height for safe handling.
	/// Using this failure code in [`ChannelManager::fail_htlc_backwards_with_reason`] is
	/// equivalent to calling [`ChannelManager::fail_htlc_backwards`].
	IncorrectOrUnknownPaymentDetails,
	/// We failed to process the payload after the onion was decrypted. You may wish to
	/// use this when receiving custom HTLC TLVs with even type numbers that you don't recognize.
	///
	/// If available, the tuple data may include the type number and byte offset in the
	/// decrypted byte stream where the failure occurred.
	InvalidOnionPayload(Option<crate::tuples::TupleU64U16>),
}
impl FailureCode {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channelmanager::FailureCode) -> Self {
		match native {
			lightning::ln::channelmanager::FailureCode::TemporaryNodeFailure => FailureCode::TemporaryNodeFailure,
			lightning::ln::channelmanager::FailureCode::RequiredNodeFeatureMissing => FailureCode::RequiredNodeFeatureMissing,
			lightning::ln::channelmanager::FailureCode::IncorrectOrUnknownPaymentDetails => FailureCode::IncorrectOrUnknownPaymentDetails,
			lightning::ln::channelmanager::FailureCode::InvalidOnionPayload(orig_a, ..) => FailureCode::InvalidOnionPayload(orig_a.as_ref().map(|inner_val| crate::tuples::TupleU64U16 { a: *(&(inner_val).0), b: *(&(inner_val).1), })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of FailureCode are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::channelmanager::FailureCode {
		match self {
			FailureCode::TemporaryNodeFailure => lightning::ln::channelmanager::FailureCode::TemporaryNodeFailure,
			FailureCode::RequiredNodeFeatureMissing => lightning::ln::channelmanager::FailureCode::RequiredNodeFeatureMissing,
			FailureCode::IncorrectOrUnknownPaymentDetails => lightning::ln::channelmanager::FailureCode::IncorrectOrUnknownPaymentDetails,
			FailureCode::InvalidOnionPayload(orig_a) => lightning::ln::channelmanager::FailureCode::InvalidOnionPayload(orig_a.map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, tuple_conv_val.b) })),
		}
	}
}

/// A lightning node's channel state machine and payment management logic, which facilitates
/// sending, forwarding, and receiving payments through lightning channels.
///
/// [`ChannelManager`] is parameterized by a number of components to achieve this.
/// - [`chain::Watch`] (typically [`ChainMonitor`]) for on-chain monitoring and enforcement of each
///   channel
/// - [`BroadcasterInterface`] for broadcasting transactions related to opening, funding, and
///   closing channels
/// - [`EntropySource`] for providing random data needed for cryptographic operations
/// - [`NodeSigner`] for cryptographic operations scoped to the node
/// - [`SignerProvider`] for providing signers whose operations are scoped to individual channels
/// - [`FeeEstimator`] to determine transaction fee rates needed to have a transaction mined in a
///   timely manner
/// - [`Router`] for finding payment paths when initiating and retrying payments
/// - [`MessageRouter`] for finding message paths when initiating and retrying onion messages
/// - [`Logger`] for logging operational information of varying degrees
///
/// Additionally, it implements the following traits:
/// - [`ChannelMessageHandler`] to handle off-chain channel activity from peers
/// - [`BaseMessageHandler`] to handle peer dis/connection and send messages to peers
/// - [`OffersMessageHandler`] for BOLT 12 message handling and sending
/// - [`EventsProvider`] to generate user-actionable [`Event`]s
/// - [`chain::Listen`] and [`chain::Confirm`] for notification of on-chain activity
///
/// Thus, [`ChannelManager`] is typically used to parameterize a [`MessageHandler`] and an
/// [`OnionMessenger`]. The latter is required to support BOLT 12 functionality.
///
/// # `ChannelManager` vs `ChannelMonitor`
///
/// It's important to distinguish between the *off-chain* management and *on-chain* enforcement of
/// lightning channels. [`ChannelManager`] exchanges messages with peers to manage the off-chain
/// state of each channel. During this process, it generates a [`ChannelMonitor`] for each channel
/// and a [`ChannelMonitorUpdate`] for each relevant change, notifying its parameterized
/// [`chain::Watch`] of them.
///
/// An implementation of [`chain::Watch`], such as [`ChainMonitor`], is responsible for aggregating
/// these [`ChannelMonitor`]s and applying any [`ChannelMonitorUpdate`]s to them. It then monitors
/// for any pertinent on-chain activity, enforcing claims as needed.
///
/// This division of off-chain management and on-chain enforcement allows for interesting node
/// setups. For instance, on-chain enforcement could be moved to a separate host or have added
/// redundancy, possibly as a watchtower. See [`chain::Watch`] for the relevant interface.
///
/// # Initialization
///
/// Use [`ChannelManager::new`] with the most recent [`BlockHash`] when creating a fresh instance.
/// Otherwise, if restarting, construct [`ChannelManagerReadArgs`] with the necessary parameters and
/// references to any deserialized [`ChannelMonitor`]s that were previously persisted. Use this to
/// deserialize the [`ChannelManager`] and feed it any new chain data since it was last online, as
/// detailed in the [`ChannelManagerReadArgs`] documentation.
///
/// ```
/// use bitcoin::BlockHash;
/// use bitcoin::network::Network;
/// use lightning::chain::BestBlock;
/// # use lightning::chain::channelmonitor::ChannelMonitor;
/// use lightning::ln::channelmanager::{ChainParameters, ChannelManager, ChannelManagerReadArgs};
/// # use lightning::routing::gossip::NetworkGraph;
/// use lightning::util::config::UserConfig;
/// use lightning::util::ser::ReadableArgs;
///
/// # fn read_channel_monitors() -> Vec<ChannelMonitor<lightning::sign::InMemorySigner>> { vec![] }
/// # fn example<
/// #     'a,
/// #     L: lightning::util::logger::Logger,
/// #     ES: lightning::sign::EntropySource,
/// #     S: for <'b> lightning::routing::scoring::LockableScore<'b, ScoreLookUp = SL>,
///
/// (documentation truncated - see the rust-lightning documentation)
#[derive(uniffi::Object)]
pub struct ChannelManager {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::ln::channelmanager::ChannelManager<std::sync::Arc<crate::lightning::chain::WatchAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>,
}
#[uniffi::export]
impl ChannelManager {
	/// Serialize the ChannelManager object into a byte array which can be read by ChannelManager::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner)
	}
	/// Constructs a new `ChannelManager` to hold several channels and route between them.
	///
	/// The current time or latest block header time can be provided as the `current_timestamp`.
	///
	/// This is the main \"logic hub\" for all channel-related actions, and implements
	/// [`ChannelMessageHandler`].
	///
	/// Non-proportional fees are fixed according to our risk using the provided fee estimator.
	///
	/// Users need to notify the new `ChannelManager` when a new block is connected or
	/// disconnected using its [`block_connected`] and [`blocks_disconnected`] methods, starting
	/// from after [`params.best_block.block_hash`]. See [`chain::Listen`] and [`chain::Confirm`] for
	/// more details.
	///
	/// [`block_connected`]: chain::Listen::block_connected
	/// [`blocks_disconnected`]: chain::Listen::blocks_disconnected
	/// [`params.best_block.block_hash`]: chain::BestBlock::block_hash
	#[uniffi::constructor]
	pub fn new(fee_est: std::sync::Arc<dyn crate::lightning::chain::chaininterface::FeeEstimator>, chain_monitor: std::sync::Arc<dyn crate::lightning::chain::Watch>, tx_broadcaster: std::sync::Arc<dyn crate::lightning::chain::chaininterface::BroadcasterInterface>, router: std::sync::Arc<dyn crate::lightning::routing::router::Router>, message_router: std::sync::Arc<dyn crate::lightning::onion_message::messenger::MessageRouter>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, signer_provider: std::sync::Arc<dyn crate::lightning::sign::SignerProvider>, config: std::sync::Arc<crate::lightning::util::config::UserConfig>, params: std::sync::Arc<crate::lightning::ln::channelmanager::ChainParameters>, current_timestamp: u32) -> Self {
		let mut ret = <lightning::ln::channelmanager::ChannelManager<std::sync::Arc<crate::lightning::chain::WatchAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::new(std::sync::Arc::new(crate::lightning::chain::chaininterface::FeeEstimatorAdapter { inner: fee_est }), std::sync::Arc::new(crate::lightning::chain::WatchAdapter { inner: chain_monitor }), std::sync::Arc::new(crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter { inner: tx_broadcaster }), std::sync::Arc::new(crate::lightning::routing::router::RouterAdapter { inner: router }), std::sync::Arc::new(crate::lightning::onion_message::messenger::MessageRouterAdapter { inner: message_router }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }), std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: node_signer }), std::sync::Arc::new(crate::lightning::sign::SignerProviderAdapter { inner: signer_provider }), { let inner_lock = config.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = params.inner.read().unwrap(); Clone::clone(&*inner_lock) }, current_timestamp);
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Gets the current [`UserConfig`] which controls some global behavior and includes the
	/// default configuration applied to all new channels.
	pub fn get_current_config(&self) -> std::sync::Arc<crate::lightning::util::config::UserConfig> {
		let mut ret = self.inner.get_current_config();
		std::sync::Arc::new(crate::lightning::util::config::UserConfig { inner: std::sync::RwLock::new(ret) })
	}
	/// Updates the current [`UserConfig`] which controls some global behavior and includes the
	/// default configuration applied to all new channels.
	pub fn set_current_config(&self, new_config: std::sync::Arc<crate::lightning::util::config::UserConfig>) {
		let mut ret = self.inner.set_current_config({ let inner_lock = new_config.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Creates a new outbound channel to the given remote node and with the given value.
	///
	/// `user_channel_id` will be provided back as in
	/// [`Event::FundingGenerationReady::user_channel_id`] to allow tracking of which events
	/// correspond with which `create_channel` call. Note that the `user_channel_id` defaults to a
	/// randomized value for inbound channels. `user_channel_id` has no meaning inside of LDK, it
	/// is simply copied to events and otherwise ignored.
	///
	/// Raises [`APIError::APIMisuseError`] when `channel_value_satoshis` > 2**24 or `push_msat` is
	/// greater than `channel_value_satoshis * 1k` or `channel_value_satoshis < 1000`.
	///
	/// Raises [`APIError::ChannelUnavailable`] if the channel cannot be opened due to failing to
	/// generate a shutdown scriptpubkey or destination script set by
	/// [`SignerProvider::get_shutdown_scriptpubkey`] or [`SignerProvider::get_destination_script`].
	///
	/// Note that we do not check if you are currently connected to the given peer. If no
	/// connection is available, the outbound `open_channel` message may fail to send, resulting in
	/// the channel eventually being silently forgotten (dropped on reload).
	///
	/// If `temporary_channel_id` is specified, it will be used as the temporary channel ID of the
	/// channel. Otherwise, a random one will be generated for you.
	///
	/// Returns the new Channel's temporary `channel_id`. This ID will appear as
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn create_channel(&self, their_network_key: bitcoin::secp256k1::PublicKey, channel_value_satoshis: u64, push_msat: u64, user_channel_id: u128, temporary_channel_id: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, override_config: Option<std::sync::Arc<crate::lightning::util::config::UserConfig>>) -> Result<std::sync::Arc<crate::lightning::ln::types::ChannelId>, crate::LdkError> {
		let mut ret = self.inner.create_channel(their_network_key, channel_value_satoshis, push_msat, user_channel_id, temporary_channel_id.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }), override_config.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Gets the list of open channels, in random order. See [`ChannelDetails`] field documentation for
	/// more information.
	pub fn list_channels(&self) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>> {
		let mut ret = self.inner.list_channels();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Gets the list of usable channels, in random order. Useful as an argument to
	/// [`Router::find_route`] to ensure non-announced channels are used.
	///
	/// These are guaranteed to have their [`ChannelDetails::is_usable`] value set to true, see the
	/// documentation for [`ChannelDetails::is_usable`] for more info on exactly what the criteria
	/// are.
	pub fn list_usable_channels(&self) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>> {
		let mut ret = self.inner.list_usable_channels();
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Gets the list of channels we have with a given counterparty, in random order.
	pub fn list_channels_with_counterparty(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>> {
		let mut ret = self.inner.list_channels_with_counterparty(&counterparty_node_id);
		ret.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: std::sync::RwLock::new(inner_ret) })).collect()
	}
	/// Returns in an undefined order recent payments that -- if not fulfilled -- have yet to find a
	/// successful path, or have unresolved HTLCs.
	///
	/// This can be useful for payments that may have been prepared, but ultimately not sent, as a
	/// result of a crash. If such a payment exists, is not listed here, and an
	/// [`Event::PaymentSent`] has not been received, you may consider resending the payment.
	///
	/// [`Event::PaymentSent`]: events::Event::PaymentSent
	pub fn list_recent_payments(&self) -> Vec<crate::lightning::ln::channelmanager::RecentPaymentDetails> {
		let mut ret = self.inner.list_recent_payments();
		ret.into_iter().map(|inner_ret| crate::lightning::ln::channelmanager::RecentPaymentDetails::from_native(&inner_ret)).collect()
	}
	/// Begins the process of closing a channel. After this call (plus some timeout), no new HTLCs
	/// will be accepted on the given channel, and after additional timeout/the closing of all
	/// pending HTLCs, the channel will be closed on chain.
	///
	///  * If we are the channel initiator, we will pay between our [`ChannelCloseMinimum`] and
	///    [`ChannelConfig::force_close_avoidance_max_fee_satoshis`] plus our [`NonAnchorChannelFee`]
	///    fee estimate.
	///  * If our counterparty is the channel initiator, we will require a channel closing
	///    transaction feerate of at least our [`ChannelCloseMinimum`] feerate or the feerate which
	///    would appear on a force-closure transaction, whichever is lower. We will allow our
	///    counterparty to pay as much fee as they'd like, however.
	///
	/// May generate a [`SendShutdown`] message event on success, which should be relayed.
	///
	/// Raises [`APIError::ChannelUnavailable`] if the channel cannot be closed due to failing to
	/// generate a shutdown scriptpubkey or destination script set by
	/// [`SignerProvider::get_shutdown_scriptpubkey`]. A force-closure may be needed to close the
	/// channel.
	///
	/// [`ChannelConfig::force_close_avoidance_max_fee_satoshis`]: crate::util::config::ChannelConfig::force_close_avoidance_max_fee_satoshis
	/// [`ChannelCloseMinimum`]: crate::chain::chaininterface::ConfirmationTarget::ChannelCloseMinimum
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn close_channel(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.close_channel(&*channel_id.inner.read().unwrap(), &counterparty_node_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Begins the process of closing a channel. After this call (plus some timeout), no new HTLCs
	/// will be accepted on the given channel, and after additional timeout/the closing of all
	/// pending HTLCs, the channel will be closed on chain.
	///
	/// `target_feerate_sat_per_1000_weight` has different meanings depending on if we initiated
	/// the channel being closed or not:
	///  * If we are the channel initiator, we will pay at least this feerate on the closing
	///    transaction. The upper-bound is set by
	///    [`ChannelConfig::force_close_avoidance_max_fee_satoshis`] plus our [`NonAnchorChannelFee`]
	///    fee estimate (or `target_feerate_sat_per_1000_weight`, if it is greater).
	///  * If our counterparty is the channel initiator, we will refuse to accept a channel closure
	///    transaction feerate below `target_feerate_sat_per_1000_weight` (or the feerate which
	///    will appear on a force-closure transaction, whichever is lower).
	///
	/// The `shutdown_script` provided  will be used as the `scriptPubKey` for the closing transaction.
	/// Will fail if a shutdown script has already been set for this channel by
	/// [`ChannelHandshakeConfig::commit_upfront_shutdown_pubkey`]. The given shutdown script must
	/// also be compatible with our and the counterparty's features.
	///
	/// May generate a [`SendShutdown`] message event on success, which should be relayed.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn close_channel_with_feerate_and_script(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, target_feerate_sats_per_1000_weight: Option<u32>, shutdown_script: Option<std::sync::Arc<crate::lightning::ln::script::ShutdownScript>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.close_channel_with_feerate_and_script(&*channel_id.inner.read().unwrap(), &counterparty_node_id, target_feerate_sats_per_1000_weight.map(|inner_arg| inner_arg), shutdown_script.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Force closes a channel, immediately broadcasting the latest local transaction(s),
	/// rejecting new HTLCs.
	///
	/// The provided `error_message` is sent to connected peers for closing
	/// channels and should be a human-readable description of what went wrong.
	///
	/// Fails if `channel_id` is unknown to the manager, or if the `counterparty_node_id`
	/// isn't the counterparty of the corresponding channel.
	pub fn force_close_broadcasting_latest_txn(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, error_message: String) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.force_close_broadcasting_latest_txn(&*channel_id.inner.read().unwrap(), &counterparty_node_id, error_message);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Force close all channels, immediately broadcasting the latest local commitment transaction
	/// for each to the chain and rejecting new HTLCs on each.
	///
	/// The provided `error_message` is sent to connected peers for closing channels and should
	/// be a human-readable description of what went wrong.
	pub fn force_close_all_channels_broadcasting_latest_txn(&self, error_message: String) {
		let mut ret = self.inner.force_close_all_channels_broadcasting_latest_txn(error_message);
		ret
	}
	/// Initiate a splice in order to add value to (splice-in) or remove value from (splice-out)
	/// the channel. This will spend the channel's funding transaction output, effectively replacing
	/// it with a new one.
	///
	/// # Required Feature Flags
	///
	/// Initiating a splice requires that the channel counterparty supports splicing. Any
	/// channel (no matter the type) can be spliced, as long as the counterparty is currently
	/// connected.
	///
	/// # Arguments
	///
	/// Provide a `contribution` to determine if value is spliced in or out. The splice initiator is
	/// responsible for paying fees for common fields, shared inputs, and shared outputs along with
	/// any contributed inputs and outputs. Fees are determined using `funding_feerate_per_kw` and
	/// must be covered by the supplied inputs for splice-in or the channel balance for splice-out.
	///
	/// An optional `locktime` for the funding transaction may be specified. If not given, the
	/// current best block height is used.
	///
	/// # Events
	///
	/// Once the funding transaction has been constructed, an [`Event::SplicePending`] will be
	/// emitted. At this point, any inputs contributed to the splice can only be re-spent if an
	/// [`Event::DiscardFunding`] is seen.
	///
	/// After initial signatures have been exchanged, [`Event::FundingTransactionReadyForSigning`]
	/// will be generated and [`ChannelManager::funding_transaction_signed`] should be called.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn splice_channel(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, contribution: crate::lightning::ln::funding::SpliceContribution, funding_feerate_per_kw: u32, locktime: Option<u32>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.splice_channel(&*channel_id.inner.read().unwrap(), &counterparty_node_id, contribution.into_native(), funding_feerate_per_kw, locktime.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Sends a payment along a given route. See [`Self::send_payment`] for more info.
	///
	/// LDK will not automatically retry this payment, though it may be manually re-sent after an
	/// [`Event::PaymentFailed`] is generated.
	pub fn send_payment_with_route(&self, route: std::sync::Arc<crate::lightning::routing::router::Route>, payment_hash: lightning_types::payment::PaymentHash, recipient_onion: std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>, payment_id: lightning::ln::channelmanager::PaymentId) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.send_payment_with_route({ let inner_lock = route.inner.read().unwrap(); Clone::clone(&*inner_lock) }, payment_hash, { let inner_lock = recipient_onion.inner.read().unwrap(); Clone::clone(&*inner_lock) }, payment_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Sends a payment to the route found using the provided [`RouteParameters`], retrying failed
	/// payment paths based on the provided `Retry`.
	///
	/// You should likely prefer [`Self::pay_for_bolt11_invoice`] or [`Self::pay_for_offer`] in
	/// general, however this method may allow for slightly more customization.
	///
	/// May generate [`UpdateHTLCs`] message(s) event on success, which should be relayed (e.g. via
	/// [`PeerManager::process_events`]).
	///
	/// # Avoiding Duplicate Payments
	///
	/// If a pending payment is currently in-flight with the same [`PaymentId`] provided, this
	/// method will error with [`RetryableSendFailure::DuplicatePayment`]. Note, however, that once a
	/// payment is no longer pending (either via [`ChannelManager::abandon_payment`], or handling of
	/// an [`Event::PaymentSent`] or [`Event::PaymentFailed`]) LDK will not stop you from sending a
	/// second payment with the same [`PaymentId`].
	///
	/// Thus, in order to ensure duplicate payments are not sent, you should implement your own
	/// tracking of payments, including state to indicate once a payment has completed. Because you
	/// should also ensure that [`PaymentHash`]es are not re-used, for simplicity, you should
	/// consider using the [`PaymentHash`] as the key for tracking payments. In that case, the
	/// [`PaymentId`] should be a copy of the [`PaymentHash`] bytes.
	///
	/// Additionally, in the scenario where we begin the process of sending a payment, but crash
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn send_payment(&self, payment_hash: lightning_types::payment::PaymentHash, recipient_onion: std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>, payment_id: lightning::ln::channelmanager::PaymentId, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, retry_strategy: crate::lightning::ln::outbound_payment::Retry) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.send_payment(payment_hash, { let inner_lock = recipient_onion.inner.read().unwrap(); Clone::clone(&*inner_lock) }, payment_id, { let inner_lock = route_params.inner.read().unwrap(); Clone::clone(&*inner_lock) }, retry_strategy.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Pays a [`Bolt11Invoice`] associated with the `payment_id`. See [`Self::send_payment`] for more info.
	///
	/// # Payment Id
	/// The invoice's `payment_hash().0` serves as a reliable choice for the `payment_id`.
	///
	/// # Handling Invoice Amounts
	/// Some invoices include a specific amount, while others require you to specify one.
	/// - If the invoice **includes** an amount, user may provide an amount greater or equal to it
	/// to allow for overpayments.
	/// - If the invoice **doesn't include** an amount, you'll need to specify `amount_msats`.
	///
	/// If these conditions aren’t met, the function will return [`Bolt11PaymentError::InvalidAmount`].
	///
	/// # Custom Routing Parameters
	/// Users can customize routing parameters via [`RouteParametersConfig`].
	/// To use default settings, call the function with [`RouteParametersConfig::default`].
	pub fn pay_for_bolt11_invoice(&self, invoice: std::sync::Arc<crate::lightning_invoice::Bolt11Invoice>, payment_id: lightning::ln::channelmanager::PaymentId, amount_msats: Option<u64>, route_params_config: std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig>, retry_strategy: crate::lightning::ln::outbound_payment::Retry) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.pay_for_bolt11_invoice(&*invoice.inner.read().unwrap(), payment_id, amount_msats.map(|inner_arg| inner_arg), { let inner_lock = route_params_config.inner.read().unwrap(); Clone::clone(&*inner_lock) }, retry_strategy.into_native());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Pays the [`Bolt12Invoice`] associated with the `payment_id` encoded in its `payer_metadata`.
	///
	/// The invoice's `payer_metadata` is used to authenticate that the invoice was indeed requested
	/// before attempting a payment. [`Bolt12PaymentError::UnexpectedInvoice`] is returned if this
	/// fails or if the encoded `payment_id` is not recognized. The latter may happen once the
	/// payment is no longer tracked because the payment was attempted after:
	/// - an invoice for the `payment_id` was already paid,
	/// - one full [timer tick] has elapsed since initially requesting the invoice when paying an
	///   offer, or
	/// - the refund corresponding to the invoice has already expired.
	///
	/// To retry the payment, request another invoice using a new `payment_id`.
	///
	/// Attempting to pay the same invoice twice while the first payment is still pending will
	/// result in a [`Bolt12PaymentError::DuplicateInvoice`].
	///
	/// Otherwise, either [`Event::PaymentSent`] or [`Event::PaymentFailed`] are used to indicate
	/// whether or not the payment was successful.
	///
	/// [timer tick]: Self::timer_tick_occurred
	pub fn send_payment_for_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>, context: Option<crate::lightning::blinded_path::message::OffersContext>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.send_payment_for_bolt12_invoice(&*invoice.inner.read().unwrap(), context.map(|inner_arg| inner_arg.into_native()));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Should be called after handling an [`Event::PersistStaticInvoice`], where the `Responder`
	/// comes from [`Event::PersistStaticInvoice::invoice_persisted_path`].
	pub fn static_invoice_persisted(&self, invoice_persisted_path: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>) {
		let mut ret = self.inner.static_invoice_persisted({ let inner_lock = invoice_persisted_path.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	/// Forwards a [`StaticInvoice`] to a payer in response to an
	/// [`Event::StaticInvoiceRequested`]. Also forwards the payer's [`InvoiceRequest`] to the
	/// async recipient, in case the recipient is online to provide the payer with a fresh
	/// [`Bolt12Invoice`].
	pub fn respond_to_static_invoice_request(&self, invoice: std::sync::Arc<crate::lightning::offers::static_invoice::StaticInvoice>, responder: std::sync::Arc<crate::lightning::onion_message::messenger::Responder>, invoice_request: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequest>, invoice_request_path: std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.respond_to_static_invoice_request({ let inner_lock = invoice.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = responder.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = invoice_request.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = invoice_request_path.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Signals that no further attempts for the given payment should occur. Useful if you have a
	/// pending outbound payment with retries remaining, but wish to stop retrying the payment before
	/// retries are exhausted.
	///
	/// # Event Generation
	///
	/// If no [`Event::PaymentFailed`] event had been generated before, one will be generated as soon
	/// as there are no remaining pending HTLCs for this payment.
	///
	/// Note that calling this method does *not* prevent a payment from succeeding. You must still
	/// wait until you receive either a [`Event::PaymentFailed`] or [`Event::PaymentSent`] event to
	/// determine the ultimate status of a payment.
	///
	/// # Requested Invoices
	///
	/// In the case of paying a [`Bolt12Invoice`] via [`ChannelManager::pay_for_offer`], abandoning
	/// the payment prior to receiving the invoice will result in an [`Event::PaymentFailed`] and
	/// prevent any attempts at paying it once received.
	///
	/// # Restart Behavior
	///
	/// If an [`Event::PaymentFailed`] is generated and we restart without first persisting the
	/// [`ChannelManager`], another [`Event::PaymentFailed`] may be generated.
	///
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn abandon_payment(&self, payment_id: lightning::ln::channelmanager::PaymentId) {
		let mut ret = self.inner.abandon_payment(payment_id);
		ret
	}
	/// Send a spontaneous payment, which is a payment that does not require the recipient to have
	/// generated an invoice. Optionally, you may specify the preimage. If you do choose to specify
	/// the preimage, it must be a cryptographically secure random value that no intermediate node
	/// would be able to guess -- otherwise, an intermediate node may claim the payment and it will
	/// never reach the recipient.
	///
	/// Similar to regular payments, you MUST NOT reuse a `payment_preimage` value. See
	/// [`send_payment`] for more information about the risks of duplicate preimage usage.
	///
	/// See [`send_payment`] documentation for more details on the idempotency guarantees provided by
	/// the [`PaymentId`] key.
	///
	/// See [`PaymentParameters::for_keysend`] for help in constructing `route_params` for spontaneous
	/// payments.
	///
	/// [`send_payment`]: Self::send_payment
	/// [`PaymentParameters::for_keysend`]: crate::routing::router::PaymentParameters::for_keysend
	pub fn send_spontaneous_payment(&self, payment_preimage: Option<lightning_types::payment::PaymentPreimage>, recipient_onion: std::sync::Arc<crate::lightning::ln::outbound_payment::RecipientOnionFields>, payment_id: lightning::ln::channelmanager::PaymentId, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, retry_strategy: crate::lightning::ln::outbound_payment::Retry) -> Result<lightning_types::payment::PaymentHash, crate::LdkError> {
		let mut ret = self.inner.send_spontaneous_payment(payment_preimage.map(|inner_arg| inner_arg), { let inner_lock = recipient_onion.inner.read().unwrap(); Clone::clone(&*inner_lock) }, payment_id, { let inner_lock = route_params.inner.read().unwrap(); Clone::clone(&*inner_lock) }, retry_strategy.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Send a payment that is probing the given route for liquidity. We calculate the
	/// [`PaymentHash`] of probes based on a static secret and a random [`PaymentId`], which allows
	/// us to easily discern them from real payments.
	pub fn send_probe(&self, path: std::sync::Arc<crate::lightning::routing::router::Path>) -> Result<crate::tuples::TuplePaymentHashPaymentId, crate::LdkError> {
		let mut ret = self.inner.send_probe({ let inner_lock = path.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TuplePaymentHashPaymentId { a: orig_a, b: orig_b, } }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Sends payment probes over all paths of a route that would be used to pay the given
	/// amount to the given `node_id`.
	///
	/// See [`ChannelManager::send_preflight_probes`] for more information.
	pub fn send_spontaneous_preflight_probes(&self, node_id: bitcoin::secp256k1::PublicKey, amount_msat: u64, final_cltv_expiry_delta: u32, liquidity_limit_multiplier: Option<u64>) -> Result<Vec<crate::tuples::TuplePaymentHashPaymentId>, crate::LdkError> {
		let mut ret = self.inner.send_spontaneous_preflight_probes(node_id, amount_msat, final_cltv_expiry_delta, liquidity_limit_multiplier.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TuplePaymentHashPaymentId { a: orig_a, b: orig_b, } }).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Sends payment probes over all paths of a route that would be used to pay a route found
	/// according to the given [`RouteParameters`].
	///
	/// This may be used to send \"pre-flight\" probes, i.e., to train our scorer before conducting
	/// the actual payment. Note this is only useful if there likely is sufficient time for the
	/// probe to settle before sending out the actual payment, e.g., when waiting for user
	/// confirmation in a wallet UI.
	///
	/// Otherwise, there is a chance the probe could take up some liquidity needed to complete the
	/// actual payment. Users should therefore be cautious and might avoid sending probes if
	/// liquidity is scarce and/or they don't expect the probe to return before they send the
	/// payment. To mitigate this issue, channels with available liquidity less than the required
	/// amount times the given `liquidity_limit_multiplier` won't be used to send pre-flight
	/// probes. If `None` is given as `liquidity_limit_multiplier`, it defaults to `3`.
	pub fn send_preflight_probes(&self, route_params: std::sync::Arc<crate::lightning::routing::router::RouteParameters>, liquidity_limit_multiplier: Option<u64>) -> Result<Vec<crate::tuples::TuplePaymentHashPaymentId>, crate::LdkError> {
		let mut ret = self.inner.send_preflight_probes({ let inner_lock = route_params.inner.read().unwrap(); Clone::clone(&*inner_lock) }, liquidity_limit_multiplier.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TuplePaymentHashPaymentId { a: orig_a, b: orig_b, } }).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Call this upon creation of a funding transaction for the given channel.
	///
	/// Returns an [`APIError::APIMisuseError`] if the funding_transaction spent non-SegWit outputs
	/// or if no output was found which matches the parameters in [`Event::FundingGenerationReady`].
	///
	/// Returns [`APIError::APIMisuseError`] if the funding transaction is not final for propagation
	/// across the p2p network.
	///
	/// Returns [`APIError::ChannelUnavailable`] if a funding transaction has already been provided
	/// for the channel or if the channel has been closed as indicated by [`Event::ChannelClosed`].
	///
	/// May panic if the output found in the funding transaction is duplicative with some other
	/// channel (note that this should be trivially prevented by using unique funding transaction
	/// keys per-channel).
	///
	/// Do NOT broadcast the funding transaction yourself. When we have safely received our
	/// counterparty's signature the funding transaction will automatically be broadcast via the
	/// [`BroadcasterInterface`] provided when this `ChannelManager` was constructed.
	///
	/// Note that this includes RBF or similar transaction replacement strategies - lightning does
	/// not currently support replacing a funding transaction on an existing channel. Instead,
	/// create a new channel with a conflicting funding transaction.
	///
	/// Note to keep the miner incentives aligned in moving the blockchain forward, we recommend
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn funding_transaction_generated(&self, temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, funding_transaction: bitcoin::transaction::Transaction) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.funding_transaction_generated({ let inner_lock = temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, counterparty_node_id, funding_transaction);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// **Unsafe**: This method does not validate the spent output. It is the caller's
	/// responsibility to ensure the spent outputs are SegWit, as well as making sure the funding
	/// transaction has a final absolute locktime, i.e., its locktime is lower than the next block height.
	///
	/// For a safer method, please refer to [`ChannelManager::funding_transaction_generated`].
	///
	/// Call this in response to a [`Event::FundingGenerationReady`] event.
	///
	/// Note that if this method is called successfully, the funding transaction won't be
	/// broadcasted and you are expected to broadcast it manually when receiving the
	/// [`Event::FundingTxBroadcastSafe`] event.
	///
	/// Returns [`APIError::ChannelUnavailable`] if a funding transaction has already been provided
	/// for the channel or if the channel has been closed as indicated by [`Event::ChannelClosed`].
	///
	/// May panic if the funding output is duplicative with some other channel (note that this
	/// should be trivially prevented by using unique funding transaction keys per-channel).
	///
	/// Note to keep the miner incentives aligned in moving the blockchain forward, we recommend
	/// the wallet software generating the funding transaction to apply anti-fee sniping as
	/// implemented by Bitcoin Core wallet. See <https://bitcoinops.org/en/topics/fee-sniping/> for
	/// more details.
	///
	/// [`Event::FundingGenerationReady`]: crate::events::Event::FundingGenerationReady
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn unsafe_manual_funding_transaction_generated(&self, temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, funding: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.unsafe_manual_funding_transaction_generated({ let inner_lock = temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, counterparty_node_id, { let inner_lock = funding.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Call this upon creation of a funding transaction for the given channel.
	///
	/// This method executes the same checks as [`ChannelManager::funding_transaction_generated`],
	/// but it does not automatically broadcast the funding transaction.
	///
	/// Call this in response to a [`Event::FundingGenerationReady`] event, only in a context where you want to manually
	/// control the broadcast of the funding transaction.
	///
	/// The associated [`ChannelMonitor`] likewise avoids broadcasting holder commitment or CPFP
	/// transactions until the funding has been observed on chain. This
	/// prevents attempting to broadcast unconfirmable commitment transactions before the channel's
	/// funding exists in a block.
	///
	/// If HTLCs would otherwise approach timeout while the funding transaction has not yet appeared
	/// on chain, the monitor avoids broadcasting force-close transactions in manual-broadcast
	/// mode until the funding is seen. It may still close the channel off-chain (emitting a
	/// `ChannelClosed` event) to avoid accepting further updates. Ensure your application either
	/// broadcasts the funding transaction in a timely manner or avoids forwarding HTLCs that could
	/// approach timeout during this interim state.
	///
	/// See also [`ChannelMonitor::broadcast_latest_holder_commitment_txn`]. For channels using
	/// manual-broadcast, calling that method has no effect until the funding has been observed
	/// on-chain.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn funding_transaction_generated_manual_broadcast(&self, temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, funding_transaction: bitcoin::transaction::Transaction) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.funding_transaction_generated_manual_broadcast({ let inner_lock = temporary_channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) }, counterparty_node_id, funding_transaction);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Handles a signed funding transaction generated by interactive transaction construction and
	/// provided by the client. Should only be called in response to a [`FundingTransactionReadyForSigning`]
	/// event.
	///
	/// Do NOT broadcast the funding transaction yourself. When we have safely received our
	/// counterparty's signature(s) the funding transaction will automatically be broadcast via the
	/// [`BroadcasterInterface`] provided when this `ChannelManager` was constructed.
	///
	/// `SIGHASH_ALL` MUST be used for all signatures when providing signatures, otherwise your
	/// funds can be held hostage!
	///
	/// LDK checks the following:
	///  * Each input spends an output that is one of P2WPKH, P2WSH, or P2TR.
	///    These were already checked by LDK when the inputs to be contributed were provided.
	///  * All signatures use the `SIGHASH_ALL` sighash type.
	///  * P2WPKH and P2TR key path spends are valid (verifies signatures)
	///
	/// NOTE:
	///  * When checking P2WSH spends, LDK tries to decode 70-72 byte witness elements as ECDSA
	///    signatures with a sighash flag. If the internal DER-decoding fails, then LDK just
	///    assumes it wasn't a signature and carries with checks. If the element can be decoded
	///    as an ECDSA signature, the the sighash flag must be `SIGHASH_ALL`.
	///  * When checking P2TR script-path spends, LDK assumes all elements of exactly 65 bytes
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn funding_transaction_signed(&self, channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, transaction: bitcoin::transaction::Transaction) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.funding_transaction_signed(&*channel_id.inner.read().unwrap(), &counterparty_node_id, transaction);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Atomically applies partial updates to the [`ChannelConfig`] of the given channels.
	///
	/// Once the updates are applied, each eligible channel (advertised with a known short channel
	/// ID and a change in [`forwarding_fee_proportional_millionths`], [`forwarding_fee_base_msat`],
	/// or [`cltv_expiry_delta`]) has a [`BroadcastChannelUpdate`] event message generated
	/// containing the new [`ChannelUpdate`] message which should be broadcast to the network.
	///
	/// Returns [`ChannelUnavailable`] when a channel is not found or an incorrect
	/// `counterparty_node_id` is provided.
	///
	/// Returns [`APIMisuseError`] when a [`cltv_expiry_delta`] update is to be applied with a value
	/// below [`MIN_CLTV_EXPIRY_DELTA`].
	///
	/// If an error is returned, none of the updates should be considered applied.
	///
	/// [`forwarding_fee_proportional_millionths`]: ChannelConfig::forwarding_fee_proportional_millionths
	/// [`forwarding_fee_base_msat`]: ChannelConfig::forwarding_fee_base_msat
	/// [`cltv_expiry_delta`]: ChannelConfig::cltv_expiry_delta
	/// [`BroadcastChannelUpdate`]: MessageSendEvent::BroadcastChannelUpdate
	/// [`ChannelUpdate`]: msgs::ChannelUpdate
	/// [`ChannelUnavailable`]: APIError::ChannelUnavailable
	/// [`APIMisuseError`]: APIError::APIMisuseError
	pub fn update_partial_channel_config(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, channel_ids: Vec<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, config_update: std::sync::Arc<crate::lightning::util::config::ChannelConfigUpdate>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.update_partial_channel_config(&counterparty_node_id, channel_ids.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &*config_update.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Atomically updates the [`ChannelConfig`] for the given channels.
	///
	/// Once the updates are applied, each eligible channel (advertised with a known short channel
	/// ID and a change in [`forwarding_fee_proportional_millionths`], [`forwarding_fee_base_msat`],
	/// or [`cltv_expiry_delta`]) has a [`BroadcastChannelUpdate`] event message generated
	/// containing the new [`ChannelUpdate`] message which should be broadcast to the network.
	///
	/// Returns [`ChannelUnavailable`] when a channel is not found or an incorrect
	/// `counterparty_node_id` is provided.
	///
	/// Returns [`APIMisuseError`] when a [`cltv_expiry_delta`] update is to be applied with a value
	/// below [`MIN_CLTV_EXPIRY_DELTA`].
	///
	/// If an error is returned, none of the updates should be considered applied.
	///
	/// [`forwarding_fee_proportional_millionths`]: ChannelConfig::forwarding_fee_proportional_millionths
	/// [`forwarding_fee_base_msat`]: ChannelConfig::forwarding_fee_base_msat
	/// [`cltv_expiry_delta`]: ChannelConfig::cltv_expiry_delta
	/// [`BroadcastChannelUpdate`]: MessageSendEvent::BroadcastChannelUpdate
	/// [`ChannelUpdate`]: msgs::ChannelUpdate
	/// [`ChannelUnavailable`]: APIError::ChannelUnavailable
	/// [`APIMisuseError`]: APIError::APIMisuseError
	pub fn update_channel_config(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, channel_ids: Vec<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, config: std::sync::Arc<crate::lightning::util::config::ChannelConfig>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.update_channel_config(&counterparty_node_id, channel_ids.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &*config.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Attempts to forward an intercepted HTLC over the provided channel id and with the provided
	/// amount to forward. Should only be called in response to an [`HTLCIntercepted`] event.
	///
	/// Intercepted HTLCs can be useful for Lightning Service Providers (LSPs) to open a just-in-time
	/// channel to a receiving node if the node lacks sufficient inbound liquidity.
	///
	/// To make use of intercepted HTLCs, set [`UserConfig::accept_intercept_htlcs`] and use
	/// [`ChannelManager::get_intercept_scid`] to generate short channel id(s) to put in the
	/// receiver's invoice route hints. These route hints will signal to LDK to generate an
	/// [`HTLCIntercepted`] event when it receives the forwarded HTLC, and this method or
	/// [`ChannelManager::fail_intercepted_htlc`] MUST be called in response to the event.
	///
	/// Note that LDK does not enforce fee requirements in `amt_to_forward_msat`, and will not stop
	/// you from forwarding more than you received. See
	/// [`HTLCIntercepted::expected_outbound_amount_msat`] for more on forwarding a different amount
	/// than expected.
	///
	/// Errors if the event was not handled in time, in which case the HTLC was automatically failed
	/// backwards.
	///
	/// [`UserConfig::accept_intercept_htlcs`]: crate::util::config::UserConfig::accept_intercept_htlcs
	/// [`HTLCIntercepted`]: events::Event::HTLCIntercepted
	/// [`HTLCIntercepted::expected_outbound_amount_msat`]: events::Event::HTLCIntercepted::expected_outbound_amount_msat
	pub fn forward_intercepted_htlc(&self, intercept_id: lightning::ln::channelmanager::InterceptId, next_hop_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, next_node_id: bitcoin::secp256k1::PublicKey, amt_to_forward_msat: u64) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.forward_intercepted_htlc(intercept_id, &*next_hop_channel_id.inner.read().unwrap(), next_node_id, amt_to_forward_msat);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Fails the intercepted HTLC indicated by intercept_id. Should only be called in response to
	/// an [`HTLCIntercepted`] event. See [`ChannelManager::forward_intercepted_htlc`].
	///
	/// Errors if the event was not handled in time, in which case the HTLC was automatically failed
	/// backwards.
	///
	/// [`HTLCIntercepted`]: events::Event::HTLCIntercepted
	pub fn fail_intercepted_htlc(&self, intercept_id: lightning::ln::channelmanager::InterceptId) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.fail_intercepted_htlc(intercept_id);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Returns whether we have pending HTLC forwards that need to be processed via
	/// [`Self::process_pending_htlc_forwards`].
	pub fn needs_pending_htlc_processing(&self) -> bool {
		let mut ret = self.inner.needs_pending_htlc_processing();
		ret
	}
	/// Processes HTLCs which are pending waiting on random forward delay.
	///
	/// Will be regularly called by LDK's background processor.
	///
	/// Users implementing their own background processing logic should call this in irregular,
	/// randomly-distributed intervals.
	pub fn process_pending_htlc_forwards(&self) {
		let mut ret = self.inner.process_pending_htlc_forwards();
		ret
	}
	/// Performs actions which should happen on startup and roughly once per minute thereafter.
	///
	/// This currently includes:
	///  * Increasing or decreasing the on-chain feerate estimates for our outbound channels,
	///  * Broadcasting [`ChannelUpdate`] messages if we've been disconnected from our peer for more
	///    than a minute, informing the network that they should no longer attempt to route over
	///    the channel.
	///  * Expiring a channel's previous [`ChannelConfig`] if necessary to only allow forwarding HTLCs
	///    with the current [`ChannelConfig`].
	///  * Removing peers which have disconnected but and no longer have any channels.
	///  * Force-closing and removing channels which have not completed establishment in a timely manner.
	///  * Forgetting about stale outbound payments, either those that have already been fulfilled
	///    or those awaiting an invoice that hasn't been delivered in the necessary amount of time.
	///    The latter is determined using the system clock in `std` and the highest seen block time
	///    minus two hours in non-`std`.
	///
	/// Note that this may cause reentrancy through [`chain::Watch::update_channel`] calls or feerate
	/// estimate fetches.
	///
	/// [`ChannelUpdate`]: msgs::ChannelUpdate
	/// [`ChannelConfig`]: crate::util::config::ChannelConfig
	pub fn timer_tick_occurred(&self) {
		let mut ret = self.inner.timer_tick_occurred();
		ret
	}
	/// Indicates that the preimage for payment_hash is unknown or the received amount is incorrect
	/// after a PaymentClaimable event, failing the HTLC back to its origin and freeing resources
	/// along the path (including in our own channel on which we received it).
	///
	/// Note that in some cases around unclean shutdown, it is possible the payment may have
	/// already been claimed by you via [`ChannelManager::claim_funds`] prior to you seeing (a
	/// second copy of) the [`events::Event::PaymentClaimable`] event. Alternatively, the payment
	/// may have already been failed automatically by LDK if it was nearing its expiration time.
	///
	/// While LDK will never claim a payment automatically on your behalf (i.e. without you calling
	/// [`ChannelManager::claim_funds`]), you should still monitor for
	/// [`events::Event::PaymentClaimed`] events even for payments you intend to fail, especially on
	/// startup during which time claims that were in-progress at shutdown may be replayed.
	pub fn fail_htlc_backwards(&self, payment_hash: lightning_types::payment::PaymentHash) {
		let mut ret = self.inner.fail_htlc_backwards(&payment_hash);
		ret
	}
	/// This is a variant of [`ChannelManager::fail_htlc_backwards`] that allows you to specify the
	/// reason for the failure.
	///
	/// See [`FailureCode`] for valid failure codes.
	pub fn fail_htlc_backwards_with_reason(&self, payment_hash: lightning_types::payment::PaymentHash, failure_code: crate::lightning::ln::channelmanager::FailureCode) {
		let mut ret = self.inner.fail_htlc_backwards_with_reason(&payment_hash, failure_code.into_native());
		ret
	}
	/// Provides a payment preimage in response to [`Event::PaymentClaimable`], generating any
	/// [`MessageSendEvent`]s needed to claim the payment.
	///
	/// This method is guaranteed to ensure the payment has been claimed but only if the current
	/// height is strictly below [`Event::PaymentClaimable::claim_deadline`]. To avoid race
	/// conditions, you should wait for an [`Event::PaymentClaimed`] before considering the payment
	/// successful. It will generally be available in the next [`process_pending_events`] call.
	///
	/// Note that if you did not set an `amount_msat` when calling [`create_inbound_payment`] or
	/// [`create_inbound_payment_for_hash`] you must check that the amount in the `PaymentClaimable`
	/// event matches your expectation. If you fail to do so and call this method, you may provide
	/// the sender \"proof-of-payment\" when they did not fulfill the full expected payment.
	///
	/// This function will fail the payment if it has custom TLVs with even type numbers, as we
	/// will assume they are unknown. If you intend to accept even custom TLVs, you should use
	/// [`claim_funds_with_known_custom_tlvs`].
	///
	/// [`Event::PaymentClaimable`]: crate::events::Event::PaymentClaimable
	/// [`Event::PaymentClaimable::claim_deadline`]: crate::events::Event::PaymentClaimable::claim_deadline
	/// [`Event::PaymentClaimed`]: crate::events::Event::PaymentClaimed
	/// [`process_pending_events`]: EventsProvider::process_pending_events
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn claim_funds(&self, payment_preimage: lightning_types::payment::PaymentPreimage) {
		let mut ret = self.inner.claim_funds(payment_preimage);
		ret
	}
	/// This is a variant of [`claim_funds`] that allows accepting a payment with custom TLVs with
	/// even type numbers.
	///
	/// # Note
	///
	/// You MUST check you've understood all even TLVs before using this to
	/// claim, otherwise you may unintentionally agree to some protocol you do not understand.
	///
	/// [`claim_funds`]: Self::claim_funds
	pub fn claim_funds_with_known_custom_tlvs(&self, payment_preimage: lightning_types::payment::PaymentPreimage) {
		let mut ret = self.inner.claim_funds_with_known_custom_tlvs(payment_preimage);
		ret
	}
	/// Gets the node_id held by this ChannelManager
	pub fn get_our_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.inner.get_our_node_id();
		ret
	}
	/// Accepts a request to open a channel after a [`Event::OpenChannelRequest`].
	///
	/// The `temporary_channel_id` parameter indicates which inbound channel should be accepted,
	/// and the `counterparty_node_id` parameter is the id of the peer which has requested to open
	/// the channel.
	///
	/// The `user_channel_id` parameter will be provided back in
	/// [`Event::ChannelClosed::user_channel_id`] to allow tracking of which events correspond
	/// with which `accept_inbound_channel`/`accept_inbound_channel_from_trusted_peer_0conf` call.
	///
	/// Note that this method will return an error and reject the channel, if it requires support
	/// for zero confirmations. Instead, `accept_inbound_channel_from_trusted_peer_0conf` must be
	/// used to accept such channels.
	///
	/// NOTE: LDK makes no attempt to prevent the counterparty from using non-standard inputs which
	/// will prevent the funding transaction from being relayed on the bitcoin network and hence being
	/// confirmed.
	///
	/// [`Event::OpenChannelRequest`]: events::Event::OpenChannelRequest
	/// [`Event::ChannelClosed::user_channel_id`]: events::Event::ChannelClosed::user_channel_id
	pub fn accept_inbound_channel(&self, temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, user_channel_id: u128, config_overrides: Option<std::sync::Arc<crate::lightning::util::config::ChannelConfigOverrides>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.accept_inbound_channel(&*temporary_channel_id.inner.read().unwrap(), &counterparty_node_id, user_channel_id, config_overrides.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Accepts a request to open a channel after a [`events::Event::OpenChannelRequest`], treating
	/// it as confirmed immediately.
	///
	/// The `user_channel_id` parameter will be provided back in
	/// [`Event::ChannelClosed::user_channel_id`] to allow tracking of which events correspond
	/// with which `accept_inbound_channel`/`accept_inbound_channel_from_trusted_peer_0conf` call.
	///
	/// Unlike [`ChannelManager::accept_inbound_channel`], this method accepts the incoming channel
	/// and (if the counterparty agrees), enables forwarding of payments immediately.
	///
	/// This fully trusts that the counterparty has honestly and correctly constructed the funding
	/// transaction and blindly assumes that it will eventually confirm.
	///
	/// If it does not confirm before we decide to close the channel, or if the funding transaction
	/// does not pay to the correct script the correct amount, *you will lose funds*.
	///
	/// [`Event::OpenChannelRequest`]: events::Event::OpenChannelRequest
	/// [`Event::ChannelClosed::user_channel_id`]: events::Event::ChannelClosed::user_channel_id
	pub fn accept_inbound_channel_from_trusted_peer_0conf(&self, temporary_channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>, counterparty_node_id: bitcoin::secp256k1::PublicKey, user_channel_id: u128, config_overrides: Option<std::sync::Arc<crate::lightning::util::config::ChannelConfigOverrides>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.accept_inbound_channel_from_trusted_peer_0conf(&*temporary_channel_id.inner.read().unwrap(), &counterparty_node_id, user_channel_id, config_overrides.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// When a call to a [`ChannelSigner`] method returns an error, this indicates that the signer
	/// is (temporarily) unavailable, and the operation should be retried later.
	///
	/// This method allows for that retry - either checking for any signer-pending messages to be
	/// attempted in every channel, or in the specifically provided channel.
	///
	/// [`ChannelSigner`]: crate::sign::ChannelSigner
	pub fn signer_unblocked(&self, channel_opt: Option<crate::tuples::TuplePublicKeyChannelId>) {
		let mut ret = self.inner.signer_unblocked(channel_opt.map(|inner_arg| { let tuple_conv_val = inner_arg; (tuple_conv_val.a, { let inner_lock = tuple_conv_val.b.inner.read().unwrap(); Clone::clone(&*inner_lock) }) }));
		ret
	}
	/// Utility for creating a BOLT11 invoice that can be verified by [`ChannelManager`] without
	/// storing any additional state. It achieves this by including a [`PaymentSecret`] in the
	/// invoice which it uses to verify that the invoice has not expired and the payment amount is
	/// sufficient, reproducing the [`PaymentPreimage`] if applicable.
	pub fn create_bolt11_invoice(&self, params: std::sync::Arc<crate::lightning::ln::channelmanager::Bolt11InvoiceParameters>) -> Result<std::sync::Arc<crate::lightning_invoice::Bolt11Invoice>, crate::LdkError> {
		let mut ret = self.inner.create_bolt11_invoice({ let obj_lock = params.inner.read().unwrap(); lightning::ln::channelmanager::Bolt11InvoiceParameters { amount_msats: Clone::clone(&obj_lock.amount_msats), description: Clone::clone(&obj_lock.description), invoice_expiry_delta_secs: Clone::clone(&obj_lock.invoice_expiry_delta_secs), min_final_cltv_expiry_delta: Clone::clone(&obj_lock.min_final_cltv_expiry_delta), payment_hash: Clone::clone(&obj_lock.payment_hash), } });
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning_invoice::Bolt11Invoice { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Retrieve an [`Offer`] for receiving async payments as an often-offline recipient. Will only
	/// return an offer if [`Self::set_paths_to_static_invoice_server`] was called and we succeeded in
	/// interactively building a [`StaticInvoice`] with the static invoice server.
	///
	/// Useful for posting offers to receive payments later, such as posting an offer on a website.
	pub fn get_async_receive_offer(&self) -> Result<std::sync::Arc<crate::lightning::offers::offer::Offer>, crate::LdkError> {
		let mut ret = self.inner.get_async_receive_offer();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Sets the [`BlindedMessagePath`]s that we will use as an async recipient to interactively build
	/// [`Offer`]s with a static invoice server, so the server can serve [`StaticInvoice`]s to payers
	/// on our behalf when we're offline.
	///
	/// This method only needs to be called once when the server first takes on the recipient as a
	/// client, or when the paths change, e.g. if the paths are set to expire at a particular time.
	pub fn set_paths_to_static_invoice_server(&self, paths_to_static_invoice_server: Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.set_paths_to_static_invoice_server(paths_to_static_invoice_server.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Pays for an [`Offer`] using the given parameters by creating an [`InvoiceRequest`] and
	/// enqueuing it to be sent via an onion message. [`ChannelManager`] will pay the actual
	/// [`Bolt12Invoice`] once it is received.
	///
	/// Uses [`InvoiceRequestBuilder`] such that the [`InvoiceRequest`] it builds is recognized by
	/// the [`ChannelManager`] when handling a [`Bolt12Invoice`] message in response to the request.
	///
	/// `amount_msats` allows you to overpay what is required to satisfy the offer, or may be
	/// required if the offer does not require a specific amount.
	///
	/// If the [`Offer`] was built from a human readable name resolved using BIP 353, you *must*
	/// instead call [`Self::pay_for_offer_from_hrn`].
	///
	/// # Payment
	///
	/// The provided `payment_id` is used to ensure that only one invoice is paid for the request
	/// when received. See [Avoiding Duplicate Payments] for other requirements once the payment has
	/// been sent.
	///
	/// To revoke the request, use [`ChannelManager::abandon_payment`] prior to receiving the
	/// invoice. If abandoned, or an invoice isn't received in a reasonable amount of time, the
	/// payment will fail with an [`Event::PaymentFailed`].
	///
	/// # Privacy
	///
	/// For payer privacy, uses a derived payer id and uses [`MessageRouter::create_blinded_paths`]
	/// to construct a [`BlindedMessagePath`] for the reply path.
	///
	/// # Note
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn pay_for_offer(&self, offer: std::sync::Arc<crate::lightning::offers::offer::Offer>, amount_msats: Option<u64>, payment_id: lightning::ln::channelmanager::PaymentId, optional_params: std::sync::Arc<crate::lightning::ln::channelmanager::OptionalOfferPaymentParams>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.pay_for_offer(&*offer.inner.read().unwrap(), amount_msats.map(|inner_arg| inner_arg), payment_id, { let obj_lock = optional_params.inner.read().unwrap(); lightning::ln::channelmanager::OptionalOfferPaymentParams { payer_note: Clone::clone(&obj_lock.payer_note), route_params_config: Clone::clone(&obj_lock.route_params_config), retry_strategy: Clone::clone(&obj_lock.retry_strategy), } });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Pays for an [`Offer`] which was built by resolving a human readable name. It is otherwise
	/// identical to [`Self::pay_for_offer`].
	pub fn pay_for_offer_from_hrn(&self, offer: std::sync::Arc<crate::lightning::offers::offer::OfferFromHrn>, amount_msats: u64, payment_id: lightning::ln::channelmanager::PaymentId, optional_params: std::sync::Arc<crate::lightning::ln::channelmanager::OptionalOfferPaymentParams>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.pay_for_offer_from_hrn(&*offer.inner.read().unwrap(), amount_msats, payment_id, { let obj_lock = optional_params.inner.read().unwrap(); lightning::ln::channelmanager::OptionalOfferPaymentParams { payer_note: Clone::clone(&obj_lock.payer_note), route_params_config: Clone::clone(&obj_lock.route_params_config), retry_strategy: Clone::clone(&obj_lock.retry_strategy), } });
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Pays for an [`Offer`] using the given parameters, including a `quantity`, by creating an
	/// [`InvoiceRequest`] and enqueuing it to be sent via an onion message. [`ChannelManager`] will
	/// pay the actual [`Bolt12Invoice`] once it is received.
	///
	/// This method is identical to [`Self::pay_for_offer`] with the one exception that it allows
	/// you to specify the [`InvoiceRequest::quantity`]. We expect this to be rather seldomly used,
	/// as the \"quantity\" feature of offers doesn't line up with common payment flows today.
	///
	/// This method is otherwise identical to [`Self::pay_for_offer`] but will additionally fail if
	/// the provided `quantity` does not meet the requirements described by
	/// [`Offer::supported_quantity`].
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	/// [`InvoiceRequest::quantity`]: crate::offers::invoice_request::InvoiceRequest::quantity
	pub fn pay_for_offer_with_quantity(&self, offer: std::sync::Arc<crate::lightning::offers::offer::Offer>, amount_msats: Option<u64>, payment_id: lightning::ln::channelmanager::PaymentId, optional_params: std::sync::Arc<crate::lightning::ln::channelmanager::OptionalOfferPaymentParams>, quantity: u64) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.pay_for_offer_with_quantity(&*offer.inner.read().unwrap(), amount_msats.map(|inner_arg| inner_arg), payment_id, { let obj_lock = optional_params.inner.read().unwrap(); lightning::ln::channelmanager::OptionalOfferPaymentParams { payer_note: Clone::clone(&obj_lock.payer_note), route_params_config: Clone::clone(&obj_lock.route_params_config), retry_strategy: Clone::clone(&obj_lock.retry_strategy), } }, quantity);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Creates a [`Bolt12Invoice`] for a [`Refund`] and enqueues it to be sent via an onion
	/// message.
	///
	/// The resulting invoice uses a [`PaymentHash`] recognized by the [`ChannelManager`] and a
	/// [`BlindedPaymentPath`] containing the [`PaymentSecret`] needed to reconstruct the
	/// corresponding [`PaymentPreimage`]. It is returned purely for informational purposes.
	///
	/// # Limitations
	///
	/// Requires a direct connection to an introduction node in [`Refund::paths`] or to
	/// [`Refund::payer_signing_pubkey`], if empty. This request is best effort; an invoice will be
	/// sent to each node meeting the aforementioned criteria, but there's no guarantee that they
	/// will be received and no retries will be made.
	///
	/// # Errors
	///
	/// Errors if:
	/// - the refund is for an unsupported chain, or
	/// - the parameterized [`Router`] is unable to create a blinded payment path or reply path for
	///   the invoice.
	///
	/// [`BlindedPaymentPath`]: crate::blinded_path::payment::BlindedPaymentPath
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn request_refund_payment(&self, refund: std::sync::Arc<crate::lightning::offers::refund::Refund>) -> Result<std::sync::Arc<crate::lightning::offers::invoice::Bolt12Invoice>, crate::LdkError> {
		let mut ret = self.inner.request_refund_payment(&*refund.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::invoice::Bolt12Invoice { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Pays for an [`Offer`] looked up using [BIP 353] Human Readable Names resolved by the DNS
	/// resolver(s) at `dns_resolvers` which resolve names according to [bLIP 32].
	///
	/// Because most wallets support on-chain or other payment schemes beyond only offers, this is
	/// deprecated in favor of the [`bitcoin-payment-instructions`] crate, which can be used to
	/// build an [`OfferFromHrn`] and call [`Self::pay_for_offer_from_hrn`]. Thus, this method is
	/// deprecated.
	///
	/// # Payment
	///
	/// The provided `payment_id` is used to ensure that only one invoice is paid for the request
	/// when received. See [Avoiding Duplicate Payments] for other requirements once the payment has
	/// been sent.
	///
	/// To revoke the request, use [`ChannelManager::abandon_payment`] prior to receiving the
	/// invoice. If abandoned, or an invoice isn't received in a reasonable amount of time, the
	/// payment will fail with an [`PaymentFailureReason::UserAbandoned`] or
	/// [`PaymentFailureReason::InvoiceRequestExpired`], respectively.
	///
	/// # Privacy
	///
	/// For payer privacy, uses a derived payer id and uses [`MessageRouter::create_blinded_paths`]
	/// to construct a [`BlindedMessagePath`] for the reply path.
	///
	/// # Errors
	///
	/// Errors if a duplicate `payment_id` is provided given the caveats in the aforementioned link.
	///
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn pay_for_offer_from_human_readable_name(&self, name: std::sync::Arc<crate::lightning::onion_message::dns_resolution::HumanReadableName>, amount_msats: u64, payment_id: lightning::ln::channelmanager::PaymentId, optional_params: std::sync::Arc<crate::lightning::ln::channelmanager::OptionalOfferPaymentParams>, dns_resolvers: Vec<crate::lightning::onion_message::messenger::Destination>) -> Result<(), crate::LdkError> {
		let mut ret = self.inner.pay_for_offer_from_human_readable_name({ let inner_lock = name.inner.read().unwrap(); Clone::clone(&*inner_lock) }, amount_msats, payment_id, { let obj_lock = optional_params.inner.read().unwrap(); lightning::ln::channelmanager::OptionalOfferPaymentParams { payer_note: Clone::clone(&obj_lock.payer_note), route_params_config: Clone::clone(&obj_lock.route_params_config), retry_strategy: Clone::clone(&obj_lock.retry_strategy), } }, dns_resolvers.into_iter().map(|inner_arg| inner_arg.into_native()).collect());
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Gets a payment secret and payment hash for use in an invoice given to a third party wishing
	/// to pay us.
	///
	/// This differs from [`create_inbound_payment_for_hash`] only in that it generates the
	/// [`PaymentHash`] and [`PaymentPreimage`] for you.
	///
	/// The [`PaymentPreimage`] will ultimately be returned to you in the [`PaymentClaimable`] event, which
	/// will have the [`PaymentClaimable::purpose`] return `Some` for [`PaymentPurpose::preimage`]. That
	/// should then be passed directly to [`claim_funds`].
	///
	/// See [`create_inbound_payment_for_hash`] for detailed documentation on behavior and requirements.
	///
	/// Note that a malicious eavesdropper can intuit whether an inbound payment was created by
	/// `create_inbound_payment` or `create_inbound_payment_for_hash` based on runtime.
	///
	/// # Note
	///
	/// If you register an inbound payment with this method, then serialize the `ChannelManager`, then
	/// deserialize it with a node running 0.0.103 and earlier, the payment will fail to be received.
	///
	/// Errors if `min_value_msat` is greater than total bitcoin supply.
	///
	/// If `min_final_cltv_expiry_delta` is set to some value, then the payment will not be receivable
	/// on versions of LDK prior to 0.0.114.
	///
	/// [`claim_funds`]: Self::claim_funds
	/// [`PaymentClaimable`]: events::Event::PaymentClaimable
	/// [`PaymentClaimable::purpose`]: events::Event::PaymentClaimable::purpose
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn create_inbound_payment(&self, min_value_msat: Option<u64>, invoice_expiry_delta_secs: u32, min_final_cltv_expiry_delta: Option<u16>) -> Result<crate::tuples::TuplePaymentHashPaymentSecret, crate::LdkError> {
		let mut ret = self.inner.create_inbound_payment(min_value_msat.map(|inner_arg| inner_arg), invoice_expiry_delta_secs, min_final_cltv_expiry_delta.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TuplePaymentHashPaymentSecret { a: orig_a, b: orig_b, } }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Gets a [`PaymentSecret`] for a given [`PaymentHash`], for which the payment preimage is
	/// stored external to LDK.
	///
	/// A [`PaymentClaimable`] event will only be generated if the [`PaymentSecret`] matches a
	/// payment secret fetched via this method or [`create_inbound_payment`], and which is at least
	/// the `min_value_msat` provided here, if one is provided.
	///
	/// The [`PaymentHash`] (and corresponding [`PaymentPreimage`]) should be globally unique, though
	/// note that LDK will not stop you from registering duplicate payment hashes for inbound
	/// payments.
	///
	/// `min_value_msat` should be set if the invoice being generated contains a value. Any payment
	/// received for the returned [`PaymentHash`] will be required to be at least `min_value_msat`
	/// before a [`PaymentClaimable`] event will be generated, ensuring that we do not provide the
	/// sender \"proof-of-payment\" unless they have paid the required amount.
	///
	/// `invoice_expiry_delta_secs` describes the number of seconds that the invoice is valid for
	/// in excess of the current time. This should roughly match the expiry time set in the invoice.
	/// After this many seconds, we will remove the inbound payment, resulting in any attempts to
	/// pay the invoice failing. The BOLT spec suggests 3,600 secs as a default validity time for
	/// invoices when no timeout is set.
	///
	/// Note that we use block header time to time-out pending inbound payments (with some margin
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn create_inbound_payment_for_hash(&self, payment_hash: lightning_types::payment::PaymentHash, min_value_msat: Option<u64>, invoice_expiry_delta_secs: u32, min_final_cltv_expiry: Option<u16>) -> Result<lightning_types::payment::PaymentSecret, crate::LdkError> {
		let mut ret = self.inner.create_inbound_payment_for_hash(payment_hash, min_value_msat.map(|inner_arg| inner_arg), invoice_expiry_delta_secs, min_final_cltv_expiry.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Gets an LDK-generated payment preimage from a payment hash and payment secret that were
	/// previously returned from [`create_inbound_payment`].
	///
	/// [`create_inbound_payment`]: Self::create_inbound_payment
	pub fn get_payment_preimage(&self, payment_hash: lightning_types::payment::PaymentHash, payment_secret: lightning_types::payment::PaymentSecret) -> Result<lightning_types::payment::PaymentPreimage, crate::LdkError> {
		let mut ret = self.inner.get_payment_preimage(payment_hash, payment_secret);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// [`BlindedMessagePath`]s for an async recipient to communicate with this node and interactively
	/// build [`Offer`]s and [`StaticInvoice`]s for receiving async payments.
	///
	/// ## Usage
	/// 1. Static invoice server calls [`Self::blinded_paths_for_async_recipient`]
	/// 2. Static invoice server communicates the resulting paths out-of-band to the async recipient,
	///    who calls [`Self::set_paths_to_static_invoice_server`] to configure themselves with these
	///    paths
	/// 3. Async recipient automatically sends [`OfferPathsRequest`]s over the configured paths, and
	///    uses the resulting paths from the server's [`OfferPaths`] response to build their async
	///    receive offer
	///
	/// If `relative_expiry` is unset, the [`BlindedMessagePath`]s will never expire.
	///
	/// Returns the paths that the recipient should be configured with via
	/// [`Self::set_paths_to_static_invoice_server`].
	///
	/// The provided `recipient_id` must uniquely identify the recipient, and will be surfaced later
	/// when the recipient provides us with a static invoice to persist and serve to payers on their
	/// behalf.
	pub fn blinded_paths_for_async_recipient(&self, recipient_id: Vec<u8>, relative_expiry: Option<std::time::Duration>) -> Result<Vec<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, crate::LdkError> {
		let mut ret = self.inner.blinded_paths_for_async_recipient(recipient_id, relative_expiry.map(|inner_arg| inner_arg));
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::blinded_path::message::BlindedMessagePath { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Gets a fake short channel id for use in receiving [phantom node payments]. These fake scids
	/// are used when constructing the phantom invoice's route hints.
	///
	/// [phantom node payments]: crate::sign::PhantomKeysManager
	pub fn get_phantom_scid(&self) -> u64 {
		let mut ret = self.inner.get_phantom_scid();
		ret
	}
	/// Gets route hints for use in receiving [phantom node payments].
	///
	/// [phantom node payments]: crate::sign::PhantomKeysManager
	pub fn get_phantom_route_hints(&self) -> std::sync::Arc<crate::lightning::ln::channelmanager::PhantomRouteHints> {
		let mut ret = self.inner.get_phantom_route_hints();
		std::sync::Arc::new(crate::lightning::ln::channelmanager::PhantomRouteHints { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets a fake short channel id for use in receiving intercepted payments. These fake scids are
	/// used when constructing the route hints for HTLCs intended to be intercepted. See
	/// [`ChannelManager::forward_intercepted_htlc`].
	///
	/// Note that this method is not guaranteed to return unique values, you may need to call it a few
	/// times to get a unique scid.
	pub fn get_intercept_scid(&self) -> u64 {
		let mut ret = self.inner.get_intercept_scid();
		ret
	}
	/// Gets inflight HTLC information by processing pending outbound payments that are in
	/// our channels. May be used during pathfinding to account for in-use channel liquidity.
	pub fn compute_inflight_htlcs(&self) -> std::sync::Arc<crate::lightning::routing::router::InFlightHtlcs> {
		let mut ret = self.inner.compute_inflight_htlcs();
		std::sync::Arc::new(crate::lightning::routing::router::InFlightHtlcs { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets a [`Future`] that completes when this [`ChannelManager`] may need to be persisted or
	/// may have events that need processing.
	///
	/// In order to check if this [`ChannelManager`] needs persisting, call
	/// [`Self::get_and_clear_needs_persistence`].
	///
	/// Note that callbacks registered on the [`Future`] MUST NOT call back into this
	/// [`ChannelManager`] and should instead register actions to be taken later.
	pub fn get_event_or_persistence_needed_future(&self) -> std::sync::Arc<crate::lightning::util::wakers::Future> {
		let mut ret = self.inner.get_event_or_persistence_needed_future();
		std::sync::Arc::new(crate::lightning::util::wakers::Future { inner: std::sync::RwLock::new(ret) })
	}
	/// Returns true if this [`ChannelManager`] needs to be persisted.
	///
	/// See [`Self::get_event_or_persistence_needed_future`] for retrieving a [`Future`] that
	/// indicates this should be checked.
	pub fn get_and_clear_needs_persistence(&self) -> bool {
		let mut ret = self.inner.get_and_clear_needs_persistence();
		ret
	}
	/// Gets the latest best block which was connected either via the [`chain::Listen`] or
	/// [`chain::Confirm`] interfaces.
	pub fn current_best_block(&self) -> std::sync::Arc<crate::lightning::chain::BestBlock> {
		let mut ret = self.inner.current_best_block();
		std::sync::Arc::new(crate::lightning::chain::BestBlock { inner: std::sync::RwLock::new(ret) })
	}
	/// Fetches the set of [`NodeFeatures`] flags that are provided by or required by
	/// [`ChannelManager`].
	pub fn node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = self.inner.node_features();
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Fetches the set of [`ChannelFeatures`] flags that are provided by or required by
	/// [`ChannelManager`].
	pub fn channel_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelFeatures> {
		let mut ret = self.inner.channel_features();
		std::sync::Arc::new(crate::lightning_types::features::ChannelFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Fetches the set of [`ChannelTypeFeatures`] flags that are provided by or required by
	/// [`ChannelManager`].
	pub fn channel_type_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures> {
		let mut ret = self.inner.channel_type_features();
		std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Fetches the set of [`InitFeatures`] flags that are provided by or required by
	/// [`ChannelManager`].
	pub fn init_features(&self) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = self.inner.init_features();
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	/// Creates an [`OfferBuilder`] such that the [`Offer`] it builds is recognized by the
	/// [`ChannelManager`] when handling [`InvoiceRequest`] messages for the offer. The offer's
	/// expiration will be `absolute_expiry` if `Some`, otherwise it will not expire.
	///
	/// # Privacy
	///
	/// Uses [`MessageRouter`] provided at construction to construct a [`BlindedMessagePath`] for
	/// the offer. See the documentation of the selected [`MessageRouter`] for details on how it
	/// selects blinded paths including privacy implications and reliability tradeoffs.
	///
	/// Also, uses a derived signing pubkey in the offer for recipient privacy.
	///
	/// # Limitations
	///
	/// See [`OffersMessageFlow::create_offer_builder`] for limitations on the offer builder.
	///
	/// # Errors
	///
	/// Errors if the parameterized [`MessageRouter`] is unable to create a blinded path for the offer.
	///
	/// [`BlindedMessagePath`]: crate::blinded_path::message::BlindedMessagePath
	/// [`Offer`]: crate::offers::offer::Offer
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	///
	/// The builder this returns in native Rust is applied immediately: each Option-al
	/// argument, when set, invokes the corresponding builder method before building.
	pub fn create_offer(&self, chain: Option<bitcoin::network::Network>, amount_msats: Option<u64>, absolute_expiry: Option<std::time::Duration>, description: Option<String>, issuer: Option<String>, path: Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, supported_quantity: Option<std::sync::Arc<crate::lightning::offers::offer::Quantity>>) -> Result<std::sync::Arc<crate::lightning::offers::offer::Offer>, crate::LdkError> {
		let mut builder = <lightning::ln::channelmanager::ChannelManager<std::sync::Arc<crate::lightning::chain::WatchAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::create_offer_builder(&*self.inner);
		let mut builder = match builder {
			Ok(builder) => builder,
			Err(e) => return Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		};
		if let Some(setter_val) = chain { builder.chain(setter_val); }
		if let Some(setter_val) = amount_msats { builder.amount_msats(setter_val); }
		if let Some(setter_val) = absolute_expiry { builder.absolute_expiry(setter_val); }
		if let Some(setter_val) = description { builder.description(setter_val); }
		if let Some(setter_val) = issuer { builder.issuer(setter_val); }
		if let Some(setter_val) = path { builder.path({ let inner_lock = setter_val.inner.read().unwrap(); Clone::clone(&*inner_lock) }); }
		if let Some(setter_val) = supported_quantity { builder.supported_quantity({ let inner_lock = setter_val.inner.read().unwrap(); Clone::clone(&*inner_lock) }); }
		let mut ret = builder.build();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::offer::Offer { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Creates a [`RefundBuilder`] such that the [`Refund`] it builds is recognized by the
	/// [`ChannelManager`] when handling [`Bolt12Invoice`] messages for the refund.
	///
	/// # Payment
	///
	/// The provided `payment_id` is used to ensure that only one invoice is paid for the refund.
	/// See [Avoiding Duplicate Payments] for other requirements once the payment has been sent.
	///
	/// The builder will have the provided expiration set. Any changes to the expiration on the
	/// returned builder will not be honored by [`ChannelManager`]. For non-`std`, the highest seen
	/// block time minus two hours is used for the current time when determining if the refund has
	/// expired.
	///
	/// To revoke the refund, use [`ChannelManager::abandon_payment`] prior to receiving the
	/// invoice. If abandoned, or an invoice isn't received before expiration, the payment will fail
	/// with an [`Event::PaymentFailed`].
	///
	/// If `max_total_routing_fee_msat` is not specified, The default from
	/// [`RouteParameters::from_payment_params_and_value`] is applied.
	///
	/// # Privacy
	///
	/// Uses [`MessageRouter`] provided at construction to construct a [`BlindedMessagePath`] for
	///
	/// (documentation truncated - see the rust-lightning documentation)
	///
	/// The builder this returns in native Rust is applied immediately: each Option-al
	/// argument, when set, invokes the corresponding builder method before building.
	pub fn create_refund(&self, amount_msats: u64, absolute_expiry: std::time::Duration, payment_id: lightning::ln::channelmanager::PaymentId, retry_strategy: crate::lightning::ln::outbound_payment::Retry, route_params_config: std::sync::Arc<crate::lightning::routing::router::RouteParametersConfig>, description: Option<String>, issuer: Option<String>, path: Option<std::sync::Arc<crate::lightning::blinded_path::message::BlindedMessagePath>>, chain: Option<bitcoin::network::Network>, quantity: Option<u64>, payer_note: Option<String>) -> Result<std::sync::Arc<crate::lightning::offers::refund::Refund>, crate::LdkError> {
		let mut builder = <lightning::ln::channelmanager::ChannelManager<std::sync::Arc<crate::lightning::chain::WatchAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::sign::EntropySourceAdapter>, std::sync::Arc<crate::lightning::sign::NodeSignerAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::chain::chaininterface::FeeEstimatorAdapter>, std::sync::Arc<crate::lightning::routing::router::RouterAdapter>, std::sync::Arc<crate::lightning::onion_message::messenger::MessageRouterAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::create_refund_builder(&*self.inner, amount_msats, absolute_expiry, payment_id, retry_strategy.into_native(), { let inner_lock = route_params_config.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		let mut builder = match builder {
			Ok(builder) => builder,
			Err(e) => return Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		};
		if let Some(setter_val) = description { builder.description(setter_val); }
		if let Some(setter_val) = issuer { builder.issuer(setter_val); }
		if let Some(setter_val) = path { builder.path({ let inner_lock = setter_val.inner.read().unwrap(); Clone::clone(&*inner_lock) }); }
		if let Some(setter_val) = chain { builder.chain(setter_val); }
		if let Some(setter_val) = quantity { builder.quantity(setter_val); }
		if let Some(setter_val) = payer_note { builder.payer_note(setter_val); }
		let mut ret = builder.build();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::offers::refund::Refund { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

use crate::lightning::onion_message::offers::OffersMessageHandler;
/// ChannelManager can be used directly anywhere an implementation of OffersMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl OffersMessageHandler for ChannelManager {
	fn handle_message(&self, message: crate::lightning::onion_message::offers::OffersMessage, context: Option<crate::lightning::blinded_path::message::OffersContext>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOffersMessageResponseInstruction> {
		let mut ret = lightning::onion_message::offers::OffersMessageHandler::handle_message(&*self.inner, message.into_native(), context.map(|inner_arg| inner_arg.into_native()), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageResponseInstruction { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn offers_message_handler_release_pending_messages(&self) -> Vec<crate::tuples::TupleOffersMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::offers::OffersMessageHandler::release_pending_messages(&*self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOffersMessageMessageSendInstructions { a: crate::lightning::onion_message::offers::OffersMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

use crate::lightning::onion_message::async_payments::AsyncPaymentsMessageHandler;
/// ChannelManager can be used directly anywhere an implementation of AsyncPaymentsMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl AsyncPaymentsMessageHandler for ChannelManager {
	fn handle_offer_paths_request(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPathsRequest>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleOfferPathsResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths_request(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleOfferPathsResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::OfferPaths { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_offer_paths(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::OfferPaths>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleServeStaticInvoiceResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_offer_paths(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleServeStaticInvoiceResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::ServeStaticInvoice { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_serve_static_invoice(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ServeStaticInvoice>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_serve_static_invoice(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret
	}
	fn handle_static_invoice_persisted(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::StaticInvoicePersisted>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_static_invoice_persisted(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native());
		ret
	}
	fn handle_held_htlc_available(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::HeldHtlcAvailable>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleReleaseHeldHtlcResponseInstruction> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_held_htlc_available(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native(), responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleReleaseHeldHtlcResponseInstruction { a: std::sync::Arc::new(crate::lightning::onion_message::async_payments::ReleaseHeldHtlc { inner: std::sync::RwLock::new(orig_a) }), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_release_held_htlc(&self, message: std::sync::Arc<crate::lightning::onion_message::async_payments::ReleaseHeldHtlc>, context: crate::lightning::blinded_path::message::AsyncPaymentsContext) {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::handle_release_held_htlc(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, context.into_native());
		ret
	}
	fn async_payments_message_handler_release_pending_messages(&self) -> Vec<crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::async_payments::AsyncPaymentsMessageHandler::release_pending_messages(&*self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleAsyncPaymentsMessageMessageSendInstructions { a: crate::lightning::onion_message::async_payments::AsyncPaymentsMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

use crate::lightning::onion_message::dns_resolution::DNSResolverMessageHandler;
/// ChannelManager can be used directly anywhere an implementation of DNSResolverMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl DNSResolverMessageHandler for ChannelManager {
	fn handle_dnssec_query(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECQuery>, responder: Option<std::sync::Arc<crate::lightning::onion_message::messenger::Responder>>) -> Option<crate::tuples::TupleDNSResolverMessageResponseInstruction> {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_query(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, responder.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }));
		ret.map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageResponseInstruction { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: std::sync::Arc::new(crate::lightning::onion_message::messenger::ResponseInstruction { inner: std::sync::RwLock::new(orig_b) }), } })
	}
	fn handle_dnssec_proof(&self, message: std::sync::Arc<crate::lightning::onion_message::dns_resolution::DNSSECProof>, context: std::sync::Arc<crate::lightning::blinded_path::message::DNSResolverContext>) {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::handle_dnssec_proof(&*self.inner, { let inner_lock = message.inner.read().unwrap(); Clone::clone(&*inner_lock) }, { let inner_lock = context.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
	fn d_n_s_resolver_message_handler_release_pending_messages(&self) -> Vec<crate::tuples::TupleDNSResolverMessageMessageSendInstructions> {
		let mut ret = lightning::onion_message::dns_resolution::DNSResolverMessageHandler::release_pending_messages(&*self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b) = inner_ret; crate::tuples::TupleDNSResolverMessageMessageSendInstructions { a: crate::lightning::onion_message::dns_resolution::DNSResolverMessage::from_native(&orig_a), b: crate::lightning::onion_message::messenger::MessageSendInstructions::from_native(&orig_b), } }).collect()
	}
}

use crate::lightning::blinded_path::NodeIdLookUp;
/// ChannelManager can be used directly anywhere an implementation of NodeIdLookUp is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl NodeIdLookUp for ChannelManager {
	fn next_node_id(&self, short_channel_id: u64) -> Option<bitcoin::secp256k1::PublicKey> {
		let mut ret = lightning::blinded_path::NodeIdLookUp::next_node_id(&*self.inner, short_channel_id);
		ret.map(|inner_ret| inner_ret)
	}
}

use crate::lightning::ln::msgs::BaseMessageHandler;
/// ChannelManager can be used directly anywhere an implementation of BaseMessageHandler is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl BaseMessageHandler for ChannelManager {
	fn get_and_clear_pending_msg_events(&self) -> Vec<crate::lightning::ln::msgs::MessageSendEvent> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::get_and_clear_pending_msg_events(&*self.inner);
		ret.into_iter().map(|inner_ret| crate::lightning::ln::msgs::MessageSendEvent::from_native(&inner_ret)).collect()
	}
	fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_disconnected(&*self.inner, their_node_id);
		ret
	}
	fn provided_node_features(&self) -> std::sync::Arc<crate::lightning_types::features::NodeFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_node_features(&*self.inner);
		std::sync::Arc::new(crate::lightning_types::features::NodeFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn provided_init_features(&self, their_node_id: bitcoin::secp256k1::PublicKey) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::provided_init_features(&*self.inner, their_node_id);
		std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
	}
	fn peer_connected(&self, their_node_id: bitcoin::secp256k1::PublicKey, msg: std::sync::Arc<crate::lightning::ln::msgs::Init>, inbound: bool) -> Result<(), crate::LdkError> {
		let mut ret = lightning::ln::msgs::BaseMessageHandler::peer_connected(&*self.inner, their_node_id, &*msg.inner.read().unwrap(), inbound);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

use crate::lightning::events::EventsProvider;
/// ChannelManager can be used directly anywhere an implementation of EventsProvider is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl EventsProvider for ChannelManager {
	fn process_pending_events(&self, handler: std::sync::Arc<dyn crate::lightning::events::EventHandler>) {
		let mut ret = lightning::events::EventsProvider::process_pending_events(&*self.inner, std::sync::Arc::new(crate::lightning::events::EventHandlerAdapter { inner: handler }));
		ret
	}
}

use crate::lightning::chain::Listen;
/// ChannelManager can be used directly anywhere an implementation of Listen is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl Listen for ChannelManager {
	fn filtered_block_connected(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32) {
		let mut ret = lightning::chain::Listen::filtered_block_connected(&*self.inner, &header, &txdata.iter().map(|tuple_val| (tuple_val.a as usize, &tuple_val.b)).collect::<Vec<_>>()[..], height);
		ret
	}
	fn blocks_disconnected(&self, fork_point_block: std::sync::Arc<crate::lightning::chain::BestBlock>) {
		let mut ret = lightning::chain::Listen::blocks_disconnected(&*self.inner, { let inner_lock = fork_point_block.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
}

use crate::lightning::chain::Confirm;
/// ChannelManager can be used directly anywhere an implementation of Confirm is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl Confirm for ChannelManager {
	fn transactions_confirmed(&self, header: bitcoin::block::Header, txdata: Vec<crate::tuples::TupleU64Transaction>, height: u32) {
		let mut ret = lightning::chain::Confirm::transactions_confirmed(&*self.inner, &header, &txdata.iter().map(|tuple_val| (tuple_val.a as usize, &tuple_val.b)).collect::<Vec<_>>()[..], height);
		ret
	}
	fn transaction_unconfirmed(&self, txid: bitcoin::hash_types::Txid) {
		let mut ret = lightning::chain::Confirm::transaction_unconfirmed(&*self.inner, &txid);
		ret
	}
	fn best_block_updated(&self, header: bitcoin::block::Header, height: u32) {
		let mut ret = lightning::chain::Confirm::best_block_updated(&*self.inner, &header, height);
		ret
	}
	fn get_relevant_txids(&self) -> Vec<crate::tuples::TupleTxidU32OptionBlockHash> {
		let mut ret = lightning::chain::Confirm::get_relevant_txids(&*self.inner);
		ret.into_iter().map(|inner_ret| { let (orig_a, orig_b, orig_c) = inner_ret; crate::tuples::TupleTxidU32OptionBlockHash { a: orig_a, b: orig_b, c: orig_c.map(|inner_ret| inner_ret), } }).collect()
	}
}

/// Chain-related parameters used to construct a new `ChannelManager`.
///
/// Typically, the block-specific parameters are derived from the best block hash for the network,
/// as a newly constructed `ChannelManager` will not have created any channels yet. These parameters
/// are not needed when deserializing a previously constructed `ChannelManager`.
#[derive(uniffi::Object)]
pub struct ChainParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channelmanager::ChainParameters>,
}
#[uniffi::export]
impl ChainParameters {
	/// Constructs a new ChainParameters given each field
	#[uniffi::constructor]
	pub fn new(network_arg: bitcoin::network::Network, best_block_arg: std::sync::Arc<crate::lightning::chain::BestBlock>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channelmanager::ChainParameters {
			network: network_arg,
			best_block: { let inner_lock = best_block_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// The network for determining the `chain_hash` in Lightning messages.
	pub fn get_network(&self) -> bitcoin::network::Network {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.network;
		Clone::clone(inner_val)
	}
	/// The network for determining the `chain_hash` in Lightning messages.
	pub fn set_network(&self, val: bitcoin::network::Network) {
		self.inner.write().unwrap().network = val;
	}
	/// The hash and height of the latest block successfully connected.
	///
	/// Used to track on-chain channel funding outputs and send payments with reliable timelocks.
	pub fn get_best_block(&self) -> std::sync::Arc<crate::lightning::chain::BestBlock> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.best_block;
		std::sync::Arc::new(crate::lightning::chain::BestBlock { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The hash and height of the latest block successfully connected.
	///
	/// Used to track on-chain channel funding outputs and send payments with reliable timelocks.
	pub fn set_best_block(&self, val: std::sync::Arc<crate::lightning::chain::BestBlock>) {
		self.inner.write().unwrap().best_block = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
}

/// Used by [`ChannelManager::list_recent_payments`] to express the status of recent payments.
/// These include payments that have yet to find a successful path, or have unresolved HTLCs.
#[derive(Clone, uniffi::Enum)]
pub enum RecentPaymentDetails {
	/// When an invoice was requested and thus a payment has not yet been sent.
	AwaitingInvoice {
		/// A user-provided identifier in [`ChannelManager::pay_for_offer`] used to uniquely identify a
		/// payment and ensure idempotency in LDK.
		payment_id: lightning::ln::channelmanager::PaymentId,
	},
	/// When a payment is still being sent and awaiting successful delivery.
	Pending {
		/// A user-provided identifier in [`send_payment`] or [`pay_for_offer`] used to uniquely
		/// identify a payment and ensure idempotency in LDK.
		///
		/// [`send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
		/// [`pay_for_offer`]: crate::ln::channelmanager::ChannelManager::pay_for_offer
		payment_id: lightning::ln::channelmanager::PaymentId,
		/// Hash of the payment that is currently being sent but has yet to be fulfilled or
		/// abandoned.
		payment_hash: lightning_types::payment::PaymentHash,
		/// Total amount (in msat, excluding fees) across all paths for this payment,
		/// not just the amount currently inflight.
		total_msat: u64,
	},
	/// When a pending payment is fulfilled, we continue tracking it until all pending HTLCs have
	/// been resolved. Upon receiving [`Event::PaymentSent`], we delay for a few minutes before the
	/// payment is removed from tracking.
	Fulfilled {
		/// A user-provided identifier in [`send_payment`] or [`pay_for_offer`] used to uniquely
		/// identify a payment and ensure idempotency in LDK.
		///
		/// [`send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
		/// [`pay_for_offer`]: crate::ln::channelmanager::ChannelManager::pay_for_offer
		payment_id: lightning::ln::channelmanager::PaymentId,
		/// Hash of the payment that was claimed. `None` for serializations of [`ChannelManager`]
		/// made before LDK version 0.0.104.
		payment_hash: Option<lightning_types::payment::PaymentHash>,
	},
	/// After a payment's retries are exhausted per the provided [`Retry`], or it is explicitly
	/// abandoned via [`ChannelManager::abandon_payment`], it is marked as abandoned until all
	/// pending HTLCs for this payment resolve and an [`Event::PaymentFailed`] is generated.
	Abandoned {
		/// A user-provided identifier in [`send_payment`] or [`pay_for_offer`] used to uniquely
		/// identify a payment and ensure idempotency in LDK.
		///
		/// [`send_payment`]: crate::ln::channelmanager::ChannelManager::send_payment
		/// [`pay_for_offer`]: crate::ln::channelmanager::ChannelManager::pay_for_offer
		payment_id: lightning::ln::channelmanager::PaymentId,
		/// Hash of the payment that we have given up trying to send.
		payment_hash: lightning_types::payment::PaymentHash,
	},
}
impl RecentPaymentDetails {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::channelmanager::RecentPaymentDetails) -> Self {
		match native {
			lightning::ln::channelmanager::RecentPaymentDetails::AwaitingInvoice { payment_id, .. } => RecentPaymentDetails::AwaitingInvoice {
				payment_id: Clone::clone(payment_id),
			},
			lightning::ln::channelmanager::RecentPaymentDetails::Pending { payment_id, payment_hash, total_msat, .. } => RecentPaymentDetails::Pending {
				payment_id: Clone::clone(payment_id),
				payment_hash: Clone::clone(payment_hash),
				total_msat: *total_msat,
			},
			lightning::ln::channelmanager::RecentPaymentDetails::Fulfilled { payment_id, payment_hash, .. } => RecentPaymentDetails::Fulfilled {
				payment_id: Clone::clone(payment_id),
				payment_hash: payment_hash.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::ln::channelmanager::RecentPaymentDetails::Abandoned { payment_id, payment_hash, .. } => RecentPaymentDetails::Abandoned {
				payment_id: Clone::clone(payment_id),
				payment_hash: Clone::clone(payment_hash),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of RecentPaymentDetails are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::channelmanager::RecentPaymentDetails {
		match self {
			RecentPaymentDetails::AwaitingInvoice { payment_id, } => lightning::ln::channelmanager::RecentPaymentDetails::AwaitingInvoice {
				payment_id: payment_id,
			},
			RecentPaymentDetails::Pending { payment_id, payment_hash, total_msat, } => lightning::ln::channelmanager::RecentPaymentDetails::Pending {
				payment_id: payment_id,
				payment_hash: payment_hash,
				total_msat: total_msat,
			},
			RecentPaymentDetails::Fulfilled { payment_id, payment_hash, } => lightning::ln::channelmanager::RecentPaymentDetails::Fulfilled {
				payment_id: payment_id,
				payment_hash: payment_hash.map(|inner_arg| inner_arg),
			},
			RecentPaymentDetails::Abandoned { payment_id, payment_hash, } => lightning::ln::channelmanager::RecentPaymentDetails::Abandoned {
				payment_id: payment_id,
				payment_hash: payment_hash,
			},
		}
	}
}

/// Route hints used in constructing invoices for [phantom node payents].
///
/// [phantom node payments]: crate::sign::PhantomKeysManager
#[derive(uniffi::Object)]
pub struct PhantomRouteHints {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channelmanager::PhantomRouteHints>,
}
#[uniffi::export]
impl PhantomRouteHints {
	/// Constructs a new PhantomRouteHints given each field
	#[uniffi::constructor]
	pub fn new(channels_arg: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>, phantom_scid_arg: u64, real_node_pubkey_arg: bitcoin::secp256k1::PublicKey) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channelmanager::PhantomRouteHints {
			channels: channels_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			phantom_scid: phantom_scid_arg,
			real_node_pubkey: real_node_pubkey_arg,
		}) }
	}
	/// Serialize the PhantomRouteHints object into a byte array which can be read by PhantomRouteHints::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PhantomRouteHints from a byte array, created by PhantomRouteHints::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::channelmanager::PhantomRouteHints as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PhantomRouteHints { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The list of channels to be included in the invoice route hints.
	pub fn get_channels(&self) -> Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.channels;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::channel_state::ChannelDetails { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The list of channels to be included in the invoice route hints.
	pub fn set_channels(&self, val: Vec<std::sync::Arc<crate::lightning::ln::channel_state::ChannelDetails>>) {
		self.inner.write().unwrap().channels = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// A fake scid used for representing the phantom node's fake channel in generating the invoice
	/// route hints.
	pub fn get_phantom_scid(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.phantom_scid;
		*inner_val
	}
	/// A fake scid used for representing the phantom node's fake channel in generating the invoice
	/// route hints.
	pub fn set_phantom_scid(&self, val: u64) {
		self.inner.write().unwrap().phantom_scid = val;
	}
	/// The pubkey of the real backing node that would ultimately receive the payment.
	pub fn get_real_node_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.real_node_pubkey;
		Clone::clone(inner_val)
	}
	/// The pubkey of the real backing node that would ultimately receive the payment.
	pub fn set_real_node_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().real_node_pubkey = val;
	}
}

/// Parameters used with [`create_bolt11_invoice`].
///
/// [`create_bolt11_invoice`]: ChannelManager::create_bolt11_invoice
#[derive(uniffi::Object)]
pub struct Bolt11InvoiceParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::channelmanager::Bolt11InvoiceParameters>,
}
#[uniffi::export]
impl Bolt11InvoiceParameters {
	/// Constructs a new Bolt11InvoiceParameters given each field
	#[uniffi::constructor]
	pub fn new(amount_msats_arg: Option<u64>, description_arg: crate::lightning_invoice::Bolt11InvoiceDescription, invoice_expiry_delta_secs_arg: Option<u32>, min_final_cltv_expiry_delta_arg: Option<u16>, payment_hash_arg: Option<lightning_types::payment::PaymentHash>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::channelmanager::Bolt11InvoiceParameters {
			amount_msats: amount_msats_arg.map(|inner_arg| inner_arg),
			description: description_arg.into_native(),
			invoice_expiry_delta_secs: invoice_expiry_delta_secs_arg.map(|inner_arg| inner_arg),
			min_final_cltv_expiry_delta: min_final_cltv_expiry_delta_arg.map(|inner_arg| inner_arg),
			payment_hash: payment_hash_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Constructs a Bolt11InvoiceParameters with sane defaults
	#[uniffi::constructor]
	pub fn default() -> Self {
		Self { inner: std::sync::RwLock::new(Default::default()) }
	}
	/// The amount for the invoice, if any.
	pub fn get_amount_msats(&self) -> Option<u64> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.amount_msats;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The amount for the invoice, if any.
	pub fn set_amount_msats(&self, val: Option<u64>) {
		self.inner.write().unwrap().amount_msats = val.map(|inner_arg| inner_arg);
	}
	/// The description for what the invoice is for, or hash of such description.
	pub fn get_description(&self) -> crate::lightning_invoice::Bolt11InvoiceDescription {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.description;
		crate::lightning_invoice::Bolt11InvoiceDescription::from_native(inner_val)
	}
	/// The description for what the invoice is for, or hash of such description.
	pub fn set_description(&self, val: crate::lightning_invoice::Bolt11InvoiceDescription) {
		self.inner.write().unwrap().description = val.into_native();
	}
	/// The invoice expiration relative to its creation time. If not set, the invoice will expire in
	/// [`DEFAULT_EXPIRY_TIME`] by default.
	///
	/// The creation time used is the duration since the Unix epoch for `std` builds. For non-`std`
	/// builds, the highest block timestamp seen is used instead. In the latter case, use a long
	/// enough expiry to account for the average block time.
	pub fn get_invoice_expiry_delta_secs(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.invoice_expiry_delta_secs;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The invoice expiration relative to its creation time. If not set, the invoice will expire in
	/// [`DEFAULT_EXPIRY_TIME`] by default.
	///
	/// The creation time used is the duration since the Unix epoch for `std` builds. For non-`std`
	/// builds, the highest block timestamp seen is used instead. In the latter case, use a long
	/// enough expiry to account for the average block time.
	pub fn set_invoice_expiry_delta_secs(&self, val: Option<u32>) {
		self.inner.write().unwrap().invoice_expiry_delta_secs = val.map(|inner_arg| inner_arg);
	}
	/// The minimum `cltv_expiry` for the last HTLC in the route. If not set, will use
	/// [`MIN_FINAL_CLTV_EXPIRY_DELTA`].
	///
	/// If set, must be at least [`MIN_FINAL_CLTV_EXPIRY_DELTA`], and a three-block buffer will be
	/// added as well to allow for up to a few new block confirmations during routing.
	pub fn get_min_final_cltv_expiry_delta(&self) -> Option<u16> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.min_final_cltv_expiry_delta;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The minimum `cltv_expiry` for the last HTLC in the route. If not set, will use
	/// [`MIN_FINAL_CLTV_EXPIRY_DELTA`].
	///
	/// If set, must be at least [`MIN_FINAL_CLTV_EXPIRY_DELTA`], and a three-block buffer will be
	/// added as well to allow for up to a few new block confirmations during routing.
	pub fn set_min_final_cltv_expiry_delta(&self, val: Option<u16>) {
		self.inner.write().unwrap().min_final_cltv_expiry_delta = val.map(|inner_arg| inner_arg);
	}
	/// The payment hash used in the invoice. If not set, a payment hash will be generated using a
	/// preimage that can be reproduced by [`ChannelManager`] without storing any state.
	///
	/// Uses the payment hash if set. This may be useful if you're building an on-chain swap or
	/// involving another protocol where the payment hash is also involved outside the scope of
	/// lightning.
	pub fn get_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_hash;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The payment hash used in the invoice. If not set, a payment hash will be generated using a
	/// preimage that can be reproduced by [`ChannelManager`] without storing any state.
	///
	/// Uses the payment hash if set. This may be useful if you're building an on-chain swap or
	/// involving another protocol where the payment hash is also involved outside the scope of
	/// lightning.
	pub fn set_payment_hash(&self, val: Option<lightning_types::payment::PaymentHash>) {
		self.inner.write().unwrap().payment_hash = val.map(|inner_arg| inner_arg);
	}
}

/// Fetches the set of [`InitFeatures`] flags that are provided by or required by
/// [`ChannelManager`].
#[uniffi::export]
pub fn provided_init_features(config: std::sync::Arc<crate::lightning::util::config::UserConfig>) -> std::sync::Arc<crate::lightning_types::features::InitFeatures> {
	let mut ret = lightning::ln::channelmanager::provided_init_features(&*config.inner.read().unwrap());
	std::sync::Arc::new(crate::lightning_types::features::InitFeatures { inner: std::sync::RwLock::new(ret) })
}
