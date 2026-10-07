// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for bumping transactions originating from [`Event`]s.
//!
//! [`Event`]: crate::events::Event
pub mod sync;

/// A descriptor used to sign for a commitment transaction's anchor output.
#[derive(uniffi::Object)]
pub struct AnchorDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::bump_transaction::AnchorDescriptor>,
}
#[uniffi::export]
impl AnchorDescriptor {
	/// Constructs a new AnchorDescriptor given each field
	#[uniffi::constructor]
	pub fn new(channel_derivation_parameters_arg: std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters>, outpoint_arg: bitcoin::transaction::OutPoint, value_arg: crate::custom_types::SatAmount) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::bump_transaction::AnchorDescriptor {
			channel_derivation_parameters: { let inner_lock = channel_derivation_parameters_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			outpoint: outpoint_arg,
			value: value_arg,
		}) }
	}
	/// The parameters required to derive the signer for the anchor input.
	pub fn get_channel_derivation_parameters(&self) -> std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.channel_derivation_parameters;
		std::sync::Arc::new(crate::lightning::sign::ChannelDerivationParameters { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The parameters required to derive the signer for the anchor input.
	pub fn set_channel_derivation_parameters(&self, val: std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters>) {
		self.inner.write().unwrap().channel_derivation_parameters = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The transaction input's outpoint corresponding to the commitment transaction's anchor
	/// output.
	pub fn get_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.outpoint;
		Clone::clone(inner_val)
	}
	/// The transaction input's outpoint corresponding to the commitment transaction's anchor
	/// output.
	pub fn set_outpoint(&self, val: bitcoin::transaction::OutPoint) {
		self.inner.write().unwrap().outpoint = val;
	}
	/// Zero-fee-commitment anchors have variable value, which is tracked here.
	pub fn get_value(&self) -> crate::custom_types::SatAmount {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.value;
		Clone::clone(inner_val)
	}
	/// Zero-fee-commitment anchors have variable value, which is tracked here.
	pub fn set_value(&self, val: crate::custom_types::SatAmount) {
		self.inner.write().unwrap().value = val;
	}
	/// Returns the UTXO to be spent by the anchor input, which can be obtained via
	/// [`Self::unsigned_tx_input`].
	pub fn previous_utxo(&self) -> bitcoin::transaction::TxOut {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.previous_utxo();
		ret
	}
	/// Returns the unsigned transaction input spending the anchor output in the commitment
	/// transaction.
	pub fn unsigned_tx_input(&self) -> bitcoin::transaction::TxIn {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.unsigned_tx_input();
		ret
	}
	/// Returns the fully signed witness required to spend the anchor output in the commitment
	/// transaction.
	pub fn tx_input_witness(&self, signature: bitcoin::secp256k1::ecdsa::Signature) -> bitcoin::Witness {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tx_input_witness(&signature);
		ret
	}
}

/// Represents the different types of transactions, originating from LDK, to be bumped.
#[derive(Clone, uniffi::Enum)]
pub enum BumpTransactionEvent {
	/// Indicates that a channel featuring anchor outputs is to be closed by broadcasting the local
	/// commitment transaction. Since commitment transactions have a static feerate pre-agreed upon,
	/// they may need additional fees to be attached through a child transaction using the popular
	/// [Child-Pays-For-Parent](https://bitcoinops.org/en/topics/cpfp) fee bumping technique. This
	/// child transaction must include the anchor input described within `anchor_descriptor` along
	/// with additional inputs to meet the target feerate. Failure to meet the target feerate
	///
	/// (documentation truncated - see the rust-lightning documentation)
	ChannelClose {
		/// The `channel_id` of the channel which has been closed.
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		/// Counterparty in the closed channel.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The unique identifier for the claim of the anchor output in the commitment transaction.
		///
		/// The identifier must map to the set of external UTXOs assigned to the claim, such that
		/// they can be reused when a new claim with the same identifier needs to be made, resulting
		/// in a fee-bumping attempt.
		claim_id: lightning::chain::ClaimId,
		/// The target feerate that the transaction package, which consists of the commitment
		/// transaction and the to-be-crafted child anchor transaction, must meet.
		package_target_feerate_sat_per_1000_weight: u32,
		/// The channel's commitment transaction to bump the fee of. This transaction should be
		/// broadcast along with the anchor transaction constructed as a result of consuming this
		/// event.
		commitment_tx: bitcoin::transaction::Transaction,
		/// The absolute fee in satoshis of the commitment transaction. This can be used along the
		/// with weight of the commitment transaction to determine its feerate.
		commitment_tx_fee_satoshis: u64,
		/// The descriptor to sign the anchor input of the anchor transaction constructed as a
		/// result of consuming this event.
		anchor_descriptor: std::sync::Arc<crate::lightning::events::bump_transaction::AnchorDescriptor>,
		/// The set of pending HTLCs on the commitment transaction that need to be resolved once the
		/// commitment transaction confirms.
		pending_htlcs: Vec<std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>>,
	},
	/// Indicates that a channel featuring anchor outputs has unilaterally closed on-chain by a
	/// holder commitment transaction and its HTLC(s) need to be resolved on-chain. In all such
	/// channels, the pre-signed HTLC transactions have a zero fee, thus requiring additional
	/// inputs and/or outputs to be attached for a timely confirmation within the chain. These
	/// additional inputs and/or outputs must be appended to the resulting HTLC transaction to
	/// meet the target feerate. Failure to meet the target feerate decreases the confirmation
	///
	/// (documentation truncated - see the rust-lightning documentation)
	HTLCResolution {
		/// The `channel_id` of the channel which has been closed.
		channel_id: std::sync::Arc<crate::lightning::ln::types::ChannelId>,
		/// Counterparty in the closed channel.
		counterparty_node_id: bitcoin::secp256k1::PublicKey,
		/// The unique identifier for the claim of the HTLCs in the confirmed commitment
		/// transaction.
		///
		/// The identifier must map to the set of external UTXOs assigned to the claim, such that
		/// they can be reused when a new claim with the same identifier needs to be made, resulting
		/// in a fee-bumping attempt.
		claim_id: lightning::chain::ClaimId,
		/// The target feerate that the resulting HTLC transaction must meet.
		target_feerate_sat_per_1000_weight: u32,
		/// The set of pending HTLCs on the confirmed commitment that need to be claimed, preferably
		/// by the same transaction.
		htlc_descriptors: Vec<std::sync::Arc<crate::lightning::sign::HTLCDescriptor>>,
		/// The locktime required for the resulting HTLC transaction.
		tx_lock_time: bitcoin::locktime::absolute::LockTime,
	},
}
impl BumpTransactionEvent {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::events::bump_transaction::BumpTransactionEvent) -> Self {
		match native {
			lightning::events::bump_transaction::BumpTransactionEvent::ChannelClose { channel_id, counterparty_node_id, claim_id, package_target_feerate_sat_per_1000_weight, commitment_tx, commitment_tx_fee_satoshis, anchor_descriptor, pending_htlcs, .. } => BumpTransactionEvent::ChannelClose {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				claim_id: Clone::clone(claim_id),
				package_target_feerate_sat_per_1000_weight: *package_target_feerate_sat_per_1000_weight,
				commitment_tx: Clone::clone(commitment_tx),
				commitment_tx_fee_satoshis: *commitment_tx_fee_satoshis,
				anchor_descriptor: std::sync::Arc::new(crate::lightning::events::bump_transaction::AnchorDescriptor { inner: std::sync::RwLock::new(Clone::clone(anchor_descriptor)) }),
				pending_htlcs: pending_htlcs.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
			},
			lightning::events::bump_transaction::BumpTransactionEvent::HTLCResolution { channel_id, counterparty_node_id, claim_id, target_feerate_sat_per_1000_weight, htlc_descriptors, tx_lock_time, .. } => BumpTransactionEvent::HTLCResolution {
				channel_id: std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(channel_id)) }),
				counterparty_node_id: Clone::clone(counterparty_node_id),
				claim_id: Clone::clone(claim_id),
				target_feerate_sat_per_1000_weight: *target_feerate_sat_per_1000_weight,
				htlc_descriptors: htlc_descriptors.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::sign::HTLCDescriptor { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				tx_lock_time: Clone::clone(tx_lock_time),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of BumpTransactionEvent are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::events::bump_transaction::BumpTransactionEvent {
		match self {
			BumpTransactionEvent::ChannelClose { channel_id, counterparty_node_id, claim_id, package_target_feerate_sat_per_1000_weight, commitment_tx, commitment_tx_fee_satoshis, anchor_descriptor, pending_htlcs, } => lightning::events::bump_transaction::BumpTransactionEvent::ChannelClose {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				claim_id: claim_id,
				package_target_feerate_sat_per_1000_weight: package_target_feerate_sat_per_1000_weight,
				commitment_tx: commitment_tx,
				commitment_tx_fee_satoshis: commitment_tx_fee_satoshis,
				anchor_descriptor: { let inner_lock = anchor_descriptor.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				pending_htlcs: pending_htlcs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			},
			BumpTransactionEvent::HTLCResolution { channel_id, counterparty_node_id, claim_id, target_feerate_sat_per_1000_weight, htlc_descriptors, tx_lock_time, } => lightning::events::bump_transaction::BumpTransactionEvent::HTLCResolution {
				channel_id: { let inner_lock = channel_id.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				counterparty_node_id: counterparty_node_id,
				claim_id: claim_id,
				target_feerate_sat_per_1000_weight: target_feerate_sat_per_1000_weight,
				htlc_descriptors: htlc_descriptors.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				tx_lock_time: tx_lock_time,
			},
		}
	}
}

/// An input that must be included in a transaction when performing coin selection through
/// [`CoinSelectionSource::select_confirmed_utxos`]. It is guaranteed to be a SegWit input, so it
/// must have an empty [`TxIn::script_sig`] when spent.
#[derive(uniffi::Object)]
pub struct Input {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::bump_transaction::Input>,
}
#[uniffi::export]
impl Input {
	/// Constructs a new Input given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: bitcoin::transaction::OutPoint, previous_utxo_arg: bitcoin::transaction::TxOut, satisfaction_weight_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::bump_transaction::Input {
			outpoint: outpoint_arg,
			previous_utxo: previous_utxo_arg,
			satisfaction_weight: satisfaction_weight_arg,
		}) }
	}
	/// The unique identifier of the input.
	pub fn get_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.outpoint;
		Clone::clone(inner_val)
	}
	/// The unique identifier of the input.
	pub fn set_outpoint(&self, val: bitcoin::transaction::OutPoint) {
		self.inner.write().unwrap().outpoint = val;
	}
	/// The UTXO being spent by the input.
	pub fn get_previous_utxo(&self) -> bitcoin::transaction::TxOut {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.previous_utxo;
		Clone::clone(inner_val)
	}
	/// The UTXO being spent by the input.
	pub fn set_previous_utxo(&self, val: bitcoin::transaction::TxOut) {
		self.inner.write().unwrap().previous_utxo = val;
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and
	/// [`TxIn::witness`], each with their lengths included, required to satisfy the output's
	/// script.
	pub fn get_satisfaction_weight(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.satisfaction_weight;
		*inner_val
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and
	/// [`TxIn::witness`], each with their lengths included, required to satisfy the output's
	/// script.
	pub fn set_satisfaction_weight(&self, val: u64) {
		self.inner.write().unwrap().satisfaction_weight = val;
	}
}

/// An unspent transaction output that is available to spend resulting from a successful
/// [`CoinSelection`] attempt.
#[derive(uniffi::Object)]
pub struct Utxo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::bump_transaction::Utxo>,
}
#[uniffi::export]
impl Utxo {
	/// Constructs a new Utxo given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: bitcoin::transaction::OutPoint, output_arg: bitcoin::transaction::TxOut, satisfaction_weight_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::bump_transaction::Utxo {
			outpoint: outpoint_arg,
			output: output_arg,
			satisfaction_weight: satisfaction_weight_arg,
		}) }
	}
	/// Serialize the Utxo object into a byte array which can be read by Utxo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Utxo from a byte array, created by Utxo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::bump_transaction::Utxo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Utxo { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The unique identifier of the output.
	pub fn get_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.outpoint;
		Clone::clone(inner_val)
	}
	/// The unique identifier of the output.
	pub fn set_outpoint(&self, val: bitcoin::transaction::OutPoint) {
		self.inner.write().unwrap().outpoint = val;
	}
	/// The output to spend.
	pub fn get_output(&self) -> bitcoin::transaction::TxOut {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.output;
		Clone::clone(inner_val)
	}
	/// The output to spend.
	pub fn set_output(&self, val: bitcoin::transaction::TxOut) {
		self.inner.write().unwrap().output = val;
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and [`TxIn::witness`], each
	/// with their lengths included, required to satisfy the output's script. The weight consumed by
	/// the input's `script_sig` must account for [`WITNESS_SCALE_FACTOR`].
	pub fn get_satisfaction_weight(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.satisfaction_weight;
		*inner_val
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and [`TxIn::witness`], each
	/// with their lengths included, required to satisfy the output's script. The weight consumed by
	/// the input's `script_sig` must account for [`WITNESS_SCALE_FACTOR`].
	pub fn set_satisfaction_weight(&self, val: u64) {
		self.inner.write().unwrap().satisfaction_weight = val;
	}
	/// Returns a `Utxo` with the `satisfaction_weight` estimate for a legacy P2PKH output.
	#[uniffi::constructor]
	pub fn new_p2pkh(outpoint: bitcoin::transaction::OutPoint, value: crate::custom_types::SatAmount, pubkey_hash: bitcoin::PubkeyHash) -> Self {
		let mut ret = <lightning::events::bump_transaction::Utxo>::new_p2pkh(outpoint, value, &pubkey_hash);
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// The result of a successful coin selection attempt for a transaction requiring additional UTXOs
/// to cover its fees.
#[derive(uniffi::Object)]
pub struct CoinSelection {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::bump_transaction::CoinSelection>,
}
#[uniffi::export]
impl CoinSelection {
	/// Constructs a new CoinSelection given each field
	#[uniffi::constructor]
	pub fn new(confirmed_utxos_arg: Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Utxo>>, change_output_arg: Option<bitcoin::transaction::TxOut>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::events::bump_transaction::CoinSelection {
			confirmed_utxos: confirmed_utxos_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			change_output: change_output_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// The set of UTXOs (with at least 1 confirmation) to spend and use within a transaction
	/// requiring additional fees.
	pub fn get_confirmed_utxos(&self) -> Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Utxo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.confirmed_utxos;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::events::bump_transaction::Utxo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The set of UTXOs (with at least 1 confirmation) to spend and use within a transaction
	/// requiring additional fees.
	pub fn set_confirmed_utxos(&self, val: Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Utxo>>) {
		self.inner.write().unwrap().confirmed_utxos = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// An additional output tracking whether any change remained after coin selection. This output
	/// should always have a value above dust for its given `script_pubkey`. It should not be
	/// spent until the transaction it belongs to confirms to ensure mempool descendant limits are
	/// not met. This implies no other party should be able to spend it except us.
	pub fn get_change_output(&self) -> Option<bitcoin::transaction::TxOut> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &inner_lock.change_output;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// An additional output tracking whether any change remained after coin selection. This output
	/// should always have a value above dust for its given `script_pubkey`. It should not be
	/// spent until the transaction it belongs to confirms to ensure mempool descendant limits are
	/// not met. This implies no other party should be able to spend it except us.
	pub fn set_change_output(&self, val: Option<bitcoin::transaction::TxOut>) {
		self.inner.write().unwrap().change_output = val.map(|inner_arg| inner_arg);
	}
}
