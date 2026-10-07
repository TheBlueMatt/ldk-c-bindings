// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and methods for constructing [`BlindedPaymentPath`]s to send a payment over.

/// Information needed to route a payment across a [`BlindedPaymentPath`].
#[derive(uniffi::Object)]
pub struct BlindedPayInfo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::BlindedPayInfo>,
}
#[uniffi::export]
impl BlindedPayInfo {
	/// Constructs a new BlindedPayInfo given each field
	#[uniffi::constructor]
	pub fn new(fee_base_msat_arg: u32, fee_proportional_millionths_arg: u32, cltv_expiry_delta_arg: u16, htlc_minimum_msat_arg: u64, htlc_maximum_msat_arg: u64, features_arg: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::BlindedPayInfo {
			fee_base_msat: fee_base_msat_arg,
			fee_proportional_millionths: fee_proportional_millionths_arg,
			cltv_expiry_delta: cltv_expiry_delta_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg,
			htlc_maximum_msat: htlc_maximum_msat_arg,
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the BlindedPayInfo object into a byte array which can be read by BlindedPayInfo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BlindedPayInfo from a byte array, created by BlindedPayInfo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::BlindedPayInfo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BlindedPayInfo { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Base fee charged (in millisatoshi) for the entire blinded path.
	pub fn get_fee_base_msat(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.fee_base_msat;
		*inner_val
	}
	/// Base fee charged (in millisatoshi) for the entire blinded path.
	pub fn set_fee_base_msat(&self, val: u32) {
		self.inner.write().unwrap().fee_base_msat = val;
	}
	/// Liquidity fee charged (in millionths of the amount transferred) for the entire blinded path
	/// (i.e., 10,000 is 1%).
	pub fn get_fee_proportional_millionths(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.fee_proportional_millionths;
		*inner_val
	}
	/// Liquidity fee charged (in millionths of the amount transferred) for the entire blinded path
	/// (i.e., 10,000 is 1%).
	pub fn set_fee_proportional_millionths(&self, val: u32) {
		self.inner.write().unwrap().fee_proportional_millionths = val;
	}
	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for the entire blinded
	/// path.
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.cltv_expiry_delta;
		*inner_val
	}
	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for the entire blinded
	/// path.
	pub fn set_cltv_expiry_delta(&self, val: u16) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// The minimum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.htlc_minimum_msat;
		*inner_val
	}
	/// The minimum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub fn set_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_minimum_msat = val;
	}
	/// The maximum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub fn get_htlc_maximum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.htlc_maximum_msat;
		*inner_val
	}
	/// The maximum HTLC value (in millisatoshi) that is acceptable to all channel peers on the
	/// blinded path from the introduction node to the recipient, accounting for any fees, i.e., as
	/// seen by the recipient.
	pub fn set_htlc_maximum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_maximum_msat = val;
	}
	/// Features set in `encrypted_data_tlv` for the `encrypted_recipient_data` TLV record in an
	/// onion payload.
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.features;
		std::sync::Arc::new(crate::lightning_types::features::BlindedHopFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Features set in `encrypted_data_tlv` for the `encrypted_recipient_data` TLV record in an
	/// onion payload.
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
}

/// A blinded path to be used for sending or receiving a payment, hiding the identity of the
/// recipient.
#[derive(uniffi::Object)]
pub struct BlindedPaymentPath {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::BlindedPaymentPath>,
}
#[uniffi::export]
impl BlindedPaymentPath {
	/// The [`BlindedPayInfo`] used to pay this blinded path.
	pub fn get_payinfo(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPayInfo> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payinfo;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::BlindedPayInfo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The [`BlindedPayInfo`] used to pay this blinded path.
	pub fn set_payinfo(&self, val: std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPayInfo>) {
		self.inner.write().unwrap().payinfo = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Create a one-hop blinded path for a payment.
	#[uniffi::constructor]
	pub fn one_hop(payee_node_id: bitcoin::secp256k1::PublicKey, payee_tlvs: std::sync::Arc<crate::lightning::blinded_path::payment::ReceiveTlvs>, min_final_cltv_expiry_delta: u16, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::blinded_path::payment::BlindedPaymentPath>::one_hop(payee_node_id, { let inner_lock = payee_tlvs.inner.read().unwrap(); Clone::clone(&*inner_lock) }, min_final_cltv_expiry_delta, std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Create a blinded path for a payment, to be forwarded along `intermediate_nodes`.
	///
	/// Errors if:
	/// * [`BlindedPayInfo`] calculation results in an integer overflow
	/// * any unknown features are required in the provided [`ForwardTlvs`]
	#[uniffi::constructor]
	pub fn new(intermediate_nodes: Vec<std::sync::Arc<crate::lightning::blinded_path::payment::PaymentForwardNode>>, payee_node_id: bitcoin::secp256k1::PublicKey, payee_tlvs: std::sync::Arc<crate::lightning::blinded_path::payment::ReceiveTlvs>, htlc_maximum_msat: u64, min_final_cltv_expiry_delta: u16, entropy_source: std::sync::Arc<dyn crate::lightning::sign::EntropySource>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::blinded_path::payment::BlindedPaymentPath>::new(intermediate_nodes.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), payee_node_id, { let inner_lock = payee_tlvs.inner.read().unwrap(); Clone::clone(&*inner_lock) }, htlc_maximum_msat, min_final_cltv_expiry_delta, std::sync::Arc::new(crate::lightning::sign::EntropySourceAdapter { inner: entropy_source }), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the introduction [`NodeId`] of the blinded path, if it is publicly reachable (i.e.,
	/// it is found in the network graph).
	pub fn public_introduction_node_id(&self, network_graph: std::sync::Arc<crate::lightning::routing::gossip::NetworkGraph>) -> Option<std::sync::Arc<crate::lightning::routing::gossip::NodeId>> {
		let mut this_lock = self.inner.read().unwrap();
		let guard_network_graph = <lightning::routing::gossip::NetworkGraph<std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::read_only(&*network_graph.inner);
		let mut ret = this_lock.public_introduction_node_id(&guard_network_graph);
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::routing::gossip::NodeId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The [`IntroductionNode`] of the blinded path.
	pub fn introduction_node(&self) -> crate::lightning::blinded_path::IntroductionNode {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.introduction_node();
		crate::lightning::blinded_path::IntroductionNode::from_native(ret)
	}
	/// Used by the [`IntroductionNode`] to decrypt its [`encrypted_payload`] to forward the payment.
	///
	/// [`encrypted_payload`]: BlindedHop::encrypted_payload
	pub fn blinding_point(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.blinding_point();
		ret
	}
	/// The [`BlindedHop`]s within the blinded path.
	pub fn blinded_hops(&self) -> Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.blinded_hops();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::blinded_path::BlindedHop { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Advance the blinded onion payment path by one hop, making the second hop into the new
	/// introduction node.
	///
	/// Will only modify `self` when returning `Ok`.
	pub fn advance_path_by_one(&self, node_signer: std::sync::Arc<dyn crate::lightning::sign::NodeSigner>, node_id_lookup: std::sync::Arc<dyn crate::lightning::blinded_path::NodeIdLookUp>) -> Result<(), crate::LdkError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.advance_path_by_one(&(std::sync::Arc::new(crate::lightning::sign::NodeSignerAdapter { inner: node_signer })), &(std::sync::Arc::new(crate::lightning::blinded_path::NodeIdLookUpAdapter { inner: node_id_lookup })), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// Builds a new [`BlindedPaymentPath`] from its constituent parts.
	///
	/// Useful when reconstructing a blinded path from previously serialized components.
	///
	/// Parameters:
	/// * `introduction_node_id`: The public key of the introduction node in the path.
	/// * `blinding_point`: The public key used for blinding the path.
	/// * `blinded_hops`: The encrypted routing information for each hop in the path.
	/// * `payinfo`: The [`BlindedPayInfo`] for the blinded path.
	#[uniffi::constructor]
	pub fn from_blinded_path_and_payinfo(introduction_node_id: bitcoin::secp256k1::PublicKey, blinding_point: bitcoin::secp256k1::PublicKey, blinded_hops: Vec<std::sync::Arc<crate::lightning::blinded_path::BlindedHop>>, payinfo: std::sync::Arc<crate::lightning::blinded_path::payment::BlindedPayInfo>) -> Self {
		let mut ret = <lightning::blinded_path::payment::BlindedPaymentPath>::from_blinded_path_and_payinfo(introduction_node_id, blinding_point, blinded_hops.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), { let inner_lock = payinfo.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// An intermediate node, its outbound channel, and relay parameters.
#[derive(uniffi::Object)]
pub struct PaymentForwardNode {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::PaymentForwardNode>,
}
#[uniffi::export]
impl PaymentForwardNode {
	/// Constructs a new PaymentForwardNode given each field
	#[uniffi::constructor]
	pub fn new(tlvs_arg: std::sync::Arc<crate::lightning::blinded_path::payment::ForwardTlvs>, node_id_arg: bitcoin::secp256k1::PublicKey, htlc_maximum_msat_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::PaymentForwardNode {
			tlvs: { let inner_lock = tlvs_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			node_id: node_id_arg,
			htlc_maximum_msat: htlc_maximum_msat_arg,
		}) }
	}
	/// The TLVs for this node's [`BlindedHop`], where the fee parameters contained within are also
	/// used for [`BlindedPayInfo`] construction.
	pub fn get_tlvs(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::ForwardTlvs> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.tlvs;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::ForwardTlvs { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The TLVs for this node's [`BlindedHop`], where the fee parameters contained within are also
	/// used for [`BlindedPayInfo`] construction.
	pub fn set_tlvs(&self, val: std::sync::Arc<crate::lightning::blinded_path::payment::ForwardTlvs>) {
		self.inner.write().unwrap().tlvs = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// This node's pubkey.
	pub fn get_node_id(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.node_id;
		Clone::clone(inner_val)
	}
	/// This node's pubkey.
	pub fn set_node_id(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().node_id = val;
	}
	/// The maximum value, in msat, that may be accepted by this node.
	pub fn get_htlc_maximum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.htlc_maximum_msat;
		*inner_val
	}
	/// The maximum value, in msat, that may be accepted by this node.
	pub fn set_htlc_maximum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_maximum_msat = val;
	}
}

/// Data to construct a [`BlindedHop`] for forwarding a payment.
#[derive(uniffi::Object)]
pub struct ForwardTlvs {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::ForwardTlvs>,
}
#[uniffi::export]
impl ForwardTlvs {
	/// Constructs a new ForwardTlvs given each field
	#[uniffi::constructor]
	pub fn new(short_channel_id_arg: u64, payment_relay_arg: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay>, payment_constraints_arg: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints>, features_arg: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>, next_blinding_override_arg: Option<bitcoin::secp256k1::PublicKey>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::ForwardTlvs {
			short_channel_id: short_channel_id_arg,
			payment_relay: { let inner_lock = payment_relay_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			payment_constraints: { let inner_lock = payment_constraints_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			next_blinding_override: next_blinding_override_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the ForwardTlvs object into a byte array which can be read by ForwardTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// The short channel id this payment should be forwarded out over.
	pub fn get_short_channel_id(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.short_channel_id;
		*inner_val
	}
	/// The short channel id this payment should be forwarded out over.
	pub fn set_short_channel_id(&self, val: u64) {
		self.inner.write().unwrap().short_channel_id = val;
	}
	/// Payment parameters for relaying over [`Self::short_channel_id`].
	pub fn get_payment_relay(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_relay;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentRelay { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Payment parameters for relaying over [`Self::short_channel_id`].
	pub fn set_payment_relay(&self, val: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay>) {
		self.inner.write().unwrap().payment_relay = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Payment constraints for relaying over [`Self::short_channel_id`].
	pub fn get_payment_constraints(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_constraints;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentConstraints { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Payment constraints for relaying over [`Self::short_channel_id`].
	pub fn set_payment_constraints(&self, val: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints>) {
		self.inner.write().unwrap().payment_constraints = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Supported and required features when relaying a payment onion containing this object's
	/// corresponding [`BlindedHop::encrypted_payload`].
	///
	/// [`BlindedHop::encrypted_payload`]: crate::blinded_path::BlindedHop::encrypted_payload
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.features;
		std::sync::Arc::new(crate::lightning_types::features::BlindedHopFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Supported and required features when relaying a payment onion containing this object's
	/// corresponding [`BlindedHop::encrypted_payload`].
	///
	/// [`BlindedHop::encrypted_payload`]: crate::blinded_path::BlindedHop::encrypted_payload
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub fn get_next_blinding_override(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.next_blinding_override;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub fn set_next_blinding_override(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().next_blinding_override = val.map(|inner_arg| inner_arg);
	}
}

/// Data to construct a [`BlindedHop`] for forwarding a Trampoline payment.
#[derive(uniffi::Object)]
pub struct TrampolineForwardTlvs {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::TrampolineForwardTlvs>,
}
#[uniffi::export]
impl TrampolineForwardTlvs {
	/// Constructs a new TrampolineForwardTlvs given each field
	#[uniffi::constructor]
	pub fn new(next_trampoline_arg: bitcoin::secp256k1::PublicKey, payment_relay_arg: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay>, payment_constraints_arg: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints>, features_arg: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>, next_blinding_override_arg: Option<bitcoin::secp256k1::PublicKey>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::TrampolineForwardTlvs {
			next_trampoline: next_trampoline_arg,
			payment_relay: { let inner_lock = payment_relay_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			payment_constraints: { let inner_lock = payment_constraints_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			features: { let inner_lock = features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			next_blinding_override: next_blinding_override_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the TrampolineForwardTlvs object into a byte array which can be read by TrampolineForwardTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// The node id to which the trampoline node must find a route.
	pub fn get_next_trampoline(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.next_trampoline;
		Clone::clone(inner_val)
	}
	/// The node id to which the trampoline node must find a route.
	pub fn set_next_trampoline(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().next_trampoline = val;
	}
	/// Payment parameters for relaying over [`Self::next_trampoline`].
	pub fn get_payment_relay(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_relay;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentRelay { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Payment parameters for relaying over [`Self::next_trampoline`].
	pub fn set_payment_relay(&self, val: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentRelay>) {
		self.inner.write().unwrap().payment_relay = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Payment constraints for relaying over [`Self::next_trampoline`].
	pub fn get_payment_constraints(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_constraints;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentConstraints { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Payment constraints for relaying over [`Self::next_trampoline`].
	pub fn set_payment_constraints(&self, val: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints>) {
		self.inner.write().unwrap().payment_constraints = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Supported and required features when relaying a payment onion containing this object's
	/// corresponding [`BlindedHop::encrypted_payload`].
	///
	/// [`BlindedHop::encrypted_payload`]: crate::blinded_path::BlindedHop::encrypted_payload
	pub fn get_features(&self) -> std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.features;
		std::sync::Arc::new(crate::lightning_types::features::BlindedHopFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Supported and required features when relaying a payment onion containing this object's
	/// corresponding [`BlindedHop::encrypted_payload`].
	///
	/// [`BlindedHop::encrypted_payload`]: crate::blinded_path::BlindedHop::encrypted_payload
	pub fn set_features(&self, val: std::sync::Arc<crate::lightning_types::features::BlindedHopFeatures>) {
		self.inner.write().unwrap().features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub fn get_next_blinding_override(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.next_blinding_override;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// Set if this [`BlindedPaymentPath`] is concatenated to another, to indicate the
	/// [`BlindedPaymentPath::blinding_point`] of the appended blinded path.
	pub fn set_next_blinding_override(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().next_blinding_override = val.map(|inner_arg| inner_arg);
	}
}

/// Data to construct a [`BlindedHop`] for receiving a payment. This payload is custom to LDK and
/// may not be valid if received by another lightning implementation.
///
/// Can only be constructed by calling [`UnauthenticatedReceiveTlvs::authenticate`].
#[derive(uniffi::Object)]
pub struct ReceiveTlvs {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::ReceiveTlvs>,
}
#[uniffi::export]
impl ReceiveTlvs {
	/// Serialize the ReceiveTlvs object into a byte array which can be read by ReceiveTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Returns the underlying TLVs.
	pub fn tlvs(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::UnauthenticatedReceiveTlvs> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tlvs();
		std::sync::Arc::new(crate::lightning::blinded_path::payment::UnauthenticatedReceiveTlvs { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
}

/// An unauthenticated [`ReceiveTlvs`].
#[derive(uniffi::Object)]
pub struct UnauthenticatedReceiveTlvs {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::UnauthenticatedReceiveTlvs>,
}
#[uniffi::export]
impl UnauthenticatedReceiveTlvs {
	/// Constructs a new UnauthenticatedReceiveTlvs given each field
	#[uniffi::constructor]
	pub fn new(payment_secret_arg: lightning_types::payment::PaymentSecret, payment_constraints_arg: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints>, payment_context_arg: crate::lightning::blinded_path::payment::PaymentContext) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::UnauthenticatedReceiveTlvs {
			payment_secret: payment_secret_arg,
			payment_constraints: { let inner_lock = payment_constraints_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			payment_context: payment_context_arg.into_native(),
		}) }
	}
	/// Serialize the UnauthenticatedReceiveTlvs object into a byte array which can be read by UnauthenticatedReceiveTlvs::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Used to authenticate the sender of a payment to the receiver and tie MPP HTLCs together.
	pub fn get_payment_secret(&self) -> lightning_types::payment::PaymentSecret {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_secret;
		Clone::clone(inner_val)
	}
	/// Used to authenticate the sender of a payment to the receiver and tie MPP HTLCs together.
	pub fn set_payment_secret(&self, val: lightning_types::payment::PaymentSecret) {
		self.inner.write().unwrap().payment_secret = val;
	}
	/// Constraints for the receiver of this payment.
	pub fn get_payment_constraints(&self) -> std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_constraints;
		std::sync::Arc::new(crate::lightning::blinded_path::payment::PaymentConstraints { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Constraints for the receiver of this payment.
	pub fn set_payment_constraints(&self, val: std::sync::Arc<crate::lightning::blinded_path::payment::PaymentConstraints>) {
		self.inner.write().unwrap().payment_constraints = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Context for the receiver of this payment.
	pub fn get_payment_context(&self) -> crate::lightning::blinded_path::payment::PaymentContext {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.payment_context;
		crate::lightning::blinded_path::payment::PaymentContext::from_native(inner_val)
	}
	/// Context for the receiver of this payment.
	pub fn set_payment_context(&self, val: crate::lightning::blinded_path::payment::PaymentContext) {
		self.inner.write().unwrap().payment_context = val.into_native();
	}
	/// Creates an authenticated [`ReceiveTlvs`], which includes an HMAC and the provide [`Nonce`]
	/// that can be use later to verify it authenticity.
	pub fn authenticate(&self, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> std::sync::Arc<crate::lightning::blinded_path::payment::ReceiveTlvs> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.authenticate({ let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &*expanded_key.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning::blinded_path::payment::ReceiveTlvs { inner: std::sync::RwLock::new(ret) })
	}
}

use crate::lightning::ln::channelmanager::Verification;
/// UnauthenticatedReceiveTlvs can be used directly anywhere an implementation of Verification is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl Verification for UnauthenticatedReceiveTlvs {
	fn hmac_for_offer_payment(&self, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Vec<u8> {
		let mut ret = lightning::ln::channelmanager::Verification::hmac_for_offer_payment(&*self.inner.read().unwrap(), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &*expanded_key.inner.read().unwrap());
		ret.to_vec()
	}
	fn verify_for_offer_payment(&self, hmac: Vec<u8>, nonce: std::sync::Arc<crate::lightning::offers::nonce::Nonce>, expanded_key: std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>) -> Result<(), crate::LdkError> {
		let mut ret = lightning::ln::channelmanager::Verification::verify_for_offer_payment(&*self.inner.read().unwrap(), TryInto::<[u8; 32]>::try_into(hmac).expect("trait implementations must return the correct number of bytes"), { let inner_lock = nonce.inner.read().unwrap(); Clone::clone(&*inner_lock) }, &*expanded_key.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// Parameters for relaying over a given [`BlindedHop`].
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
#[derive(uniffi::Object)]
pub struct PaymentRelay {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::PaymentRelay>,
}
#[uniffi::export]
impl PaymentRelay {
	/// Constructs a new PaymentRelay given each field
	#[uniffi::constructor]
	pub fn new(cltv_expiry_delta_arg: u16, fee_proportional_millionths_arg: u32, fee_base_msat_arg: u32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::PaymentRelay {
			cltv_expiry_delta: cltv_expiry_delta_arg,
			fee_proportional_millionths: fee_proportional_millionths_arg,
			fee_base_msat: fee_base_msat_arg,
		}) }
	}
	/// Serialize the PaymentRelay object into a byte array which can be read by PaymentRelay::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PaymentRelay from a byte array, created by PaymentRelay::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::PaymentRelay as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PaymentRelay { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for this [`BlindedHop`].
	pub fn get_cltv_expiry_delta(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.cltv_expiry_delta;
		*inner_val
	}
	/// Number of blocks subtracted from an incoming HTLC's `cltv_expiry` for this [`BlindedHop`].
	pub fn set_cltv_expiry_delta(&self, val: u16) {
		self.inner.write().unwrap().cltv_expiry_delta = val;
	}
	/// Liquidity fee charged (in millionths of the amount transferred) for relaying a payment over
	/// this [`BlindedHop`], (i.e., 10,000 is 1%).
	pub fn get_fee_proportional_millionths(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.fee_proportional_millionths;
		*inner_val
	}
	/// Liquidity fee charged (in millionths of the amount transferred) for relaying a payment over
	/// this [`BlindedHop`], (i.e., 10,000 is 1%).
	pub fn set_fee_proportional_millionths(&self, val: u32) {
		self.inner.write().unwrap().fee_proportional_millionths = val;
	}
	/// Base fee charged (in millisatoshi) for relaying a payment over this [`BlindedHop`].
	pub fn get_fee_base_msat(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.fee_base_msat;
		*inner_val
	}
	/// Base fee charged (in millisatoshi) for relaying a payment over this [`BlindedHop`].
	pub fn set_fee_base_msat(&self, val: u32) {
		self.inner.write().unwrap().fee_base_msat = val;
	}
}

/// Constraints for relaying over a given [`BlindedHop`].
///
/// [`BlindedHop`]: crate::blinded_path::BlindedHop
#[derive(uniffi::Object)]
pub struct PaymentConstraints {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::PaymentConstraints>,
}
#[uniffi::export]
impl PaymentConstraints {
	/// Constructs a new PaymentConstraints given each field
	#[uniffi::constructor]
	pub fn new(max_cltv_expiry_arg: u32, htlc_minimum_msat_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::PaymentConstraints {
			max_cltv_expiry: max_cltv_expiry_arg,
			htlc_minimum_msat: htlc_minimum_msat_arg,
		}) }
	}
	/// Serialize the PaymentConstraints object into a byte array which can be read by PaymentConstraints::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a PaymentConstraints from a byte array, created by PaymentConstraints::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::PaymentConstraints as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(PaymentConstraints { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The maximum total CLTV that is acceptable when relaying a payment over this [`BlindedHop`].
	pub fn get_max_cltv_expiry(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.max_cltv_expiry;
		*inner_val
	}
	/// The maximum total CLTV that is acceptable when relaying a payment over this [`BlindedHop`].
	pub fn set_max_cltv_expiry(&self, val: u32) {
		self.inner.write().unwrap().max_cltv_expiry = val;
	}
	/// The minimum value, in msat, that may be accepted by the node corresponding to this
	/// [`BlindedHop`].
	pub fn get_htlc_minimum_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.htlc_minimum_msat;
		*inner_val
	}
	/// The minimum value, in msat, that may be accepted by the node corresponding to this
	/// [`BlindedHop`].
	pub fn set_htlc_minimum_msat(&self, val: u64) {
		self.inner.write().unwrap().htlc_minimum_msat = val;
	}
}

/// The context of an inbound payment, which is included in a [`BlindedPaymentPath`] via
/// [`ReceiveTlvs`] and surfaced in [`PaymentPurpose`].
///
/// [`PaymentPurpose`]: crate::events::PaymentPurpose
#[derive(Clone, uniffi::Enum)]
pub enum PaymentContext {
	/// The payment was made for an invoice requested from a BOLT 12 [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	Bolt12Offer(std::sync::Arc<crate::lightning::blinded_path::payment::Bolt12OfferContext>),
	/// The payment was made for a static invoice requested from a BOLT 12 [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	AsyncBolt12Offer(std::sync::Arc<crate::lightning::blinded_path::payment::AsyncBolt12OfferContext>),
	/// The payment was made for an invoice sent for a BOLT 12 [`Refund`].
	///
	/// [`Refund`]: crate::offers::refund::Refund
	Bolt12Refund(std::sync::Arc<crate::lightning::blinded_path::payment::Bolt12RefundContext>),
}
impl PaymentContext {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::blinded_path::payment::PaymentContext) -> Self {
		match native {
			lightning::blinded_path::payment::PaymentContext::Bolt12Offer(orig_a, ..) => PaymentContext::Bolt12Offer(std::sync::Arc::new(crate::lightning::blinded_path::payment::Bolt12OfferContext { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::blinded_path::payment::PaymentContext::AsyncBolt12Offer(orig_a, ..) => PaymentContext::AsyncBolt12Offer(std::sync::Arc::new(crate::lightning::blinded_path::payment::AsyncBolt12OfferContext { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::blinded_path::payment::PaymentContext::Bolt12Refund(orig_a, ..) => PaymentContext::Bolt12Refund(std::sync::Arc::new(crate::lightning::blinded_path::payment::Bolt12RefundContext { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of PaymentContext are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::blinded_path::payment::PaymentContext {
		match self {
			PaymentContext::Bolt12Offer(orig_a) => lightning::blinded_path::payment::PaymentContext::Bolt12Offer({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			PaymentContext::AsyncBolt12Offer(orig_a) => lightning::blinded_path::payment::PaymentContext::AsyncBolt12Offer({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			PaymentContext::Bolt12Refund(orig_a) => lightning::blinded_path::payment::PaymentContext::Bolt12Refund({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the PaymentContext into a byte array which can be read by payment_context_read
#[uniffi::export]
pub fn payment_context_write(obj: crate::lightning::blinded_path::payment::PaymentContext) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a PaymentContext from a byte array, created by payment_context_write
#[uniffi::export]
pub fn payment_context_read(ser: Vec<u8>) -> Result<crate::lightning::blinded_path::payment::PaymentContext, crate::LdkError> {
	match <lightning::blinded_path::payment::PaymentContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::blinded_path::payment::PaymentContext::from_native(&res)),
		Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
	}
}

/// The context of a payment made for an invoice requested from a BOLT 12 [`Offer`].
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
pub struct Bolt12OfferContext {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::Bolt12OfferContext>,
}
#[uniffi::export]
impl Bolt12OfferContext {
	/// Constructs a new Bolt12OfferContext given each field
	#[uniffi::constructor]
	pub fn new(offer_id_arg: std::sync::Arc<crate::lightning::offers::offer::OfferId>, invoice_request_arg: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestFields>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::Bolt12OfferContext {
			offer_id: { let inner_lock = offer_id_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			invoice_request: { let inner_lock = invoice_request_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the Bolt12OfferContext object into a byte array which can be read by Bolt12OfferContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt12OfferContext from a byte array, created by Bolt12OfferContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::Bolt12OfferContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Bolt12OfferContext { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The identifier of the [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn get_offer_id(&self) -> std::sync::Arc<crate::lightning::offers::offer::OfferId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.offer_id;
		std::sync::Arc::new(crate::lightning::offers::offer::OfferId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The identifier of the [`Offer`].
	///
	/// [`Offer`]: crate::offers::offer::Offer
	pub fn set_offer_id(&self, val: std::sync::Arc<crate::lightning::offers::offer::OfferId>) {
		self.inner.write().unwrap().offer_id = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Fields from an [`InvoiceRequest`] sent for a [`Bolt12Invoice`].
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn get_invoice_request(&self) -> std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestFields> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.invoice_request;
		std::sync::Arc::new(crate::lightning::offers::invoice_request::InvoiceRequestFields { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Fields from an [`InvoiceRequest`] sent for a [`Bolt12Invoice`].
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn set_invoice_request(&self, val: std::sync::Arc<crate::lightning::offers::invoice_request::InvoiceRequestFields>) {
		self.inner.write().unwrap().invoice_request = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
}

/// The context of a payment made for a static invoice requested from a BOLT 12 [`Offer`].
///
/// [`Offer`]: crate::offers::offer::Offer
#[derive(uniffi::Object)]
pub struct AsyncBolt12OfferContext {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::AsyncBolt12OfferContext>,
}
#[uniffi::export]
impl AsyncBolt12OfferContext {
	/// Constructs a new AsyncBolt12OfferContext given each field
	#[uniffi::constructor]
	pub fn new(offer_nonce_arg: std::sync::Arc<crate::lightning::offers::nonce::Nonce>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::AsyncBolt12OfferContext {
			offer_nonce: { let inner_lock = offer_nonce_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the AsyncBolt12OfferContext object into a byte array which can be read by AsyncBolt12OfferContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a AsyncBolt12OfferContext from a byte array, created by AsyncBolt12OfferContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::AsyncBolt12OfferContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(AsyncBolt12OfferContext { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The [`Nonce`] used to verify that an inbound [`InvoiceRequest`] corresponds to this static
	/// invoice's offer.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	pub fn get_offer_nonce(&self) -> std::sync::Arc<crate::lightning::offers::nonce::Nonce> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.offer_nonce;
		std::sync::Arc::new(crate::lightning::offers::nonce::Nonce { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The [`Nonce`] used to verify that an inbound [`InvoiceRequest`] corresponds to this static
	/// invoice's offer.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	pub fn set_offer_nonce(&self, val: std::sync::Arc<crate::lightning::offers::nonce::Nonce>) {
		self.inner.write().unwrap().offer_nonce = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
}

/// The context of a payment made for an invoice sent for a BOLT 12 [`Refund`].
///
/// [`Refund`]: crate::offers::refund::Refund
#[derive(uniffi::Object)]
pub struct Bolt12RefundContext {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::blinded_path::payment::Bolt12RefundContext>,
}
#[uniffi::export]
impl Bolt12RefundContext {
	/// Constructs a new Bolt12RefundContext given each field
	#[uniffi::constructor]
	pub fn new() -> Self {
		Self { inner: std::sync::RwLock::new(lightning::blinded_path::payment::Bolt12RefundContext {
		}) }
	}
	/// Serialize the Bolt12RefundContext object into a byte array which can be read by Bolt12RefundContext::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Bolt12RefundContext from a byte array, created by Bolt12RefundContext::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::blinded_path::payment::Bolt12RefundContext as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Bolt12RefundContext { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}
