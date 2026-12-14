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
#[uniffi::export(Debug, Eq)]
pub struct AnchorDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::events::bump_transaction::AnchorDescriptor>,
}
impl core::fmt::Debug for AnchorDescriptor {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for AnchorDescriptor {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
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
	///
	/// The returned value is a copy: changing it does not change this AnchorDescriptor. To change this
	/// AnchorDescriptor, pass the changed value to `set_channel_derivation_parameters`.
	pub fn get_channel_derivation_parameters(&self) -> std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_derivation_parameters;
		std::sync::Arc::new(crate::lightning::sign::ChannelDerivationParameters { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The parameters required to derive the signer for the anchor input.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this AnchorDescriptor.
	pub fn set_channel_derivation_parameters(&self, val: std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters>) {
		self.inner.write().unwrap().channel_derivation_parameters = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The transaction input's outpoint corresponding to the commitment transaction's anchor
	/// output.
	pub fn get_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outpoint;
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
		let inner_val = &(&*inner_lock).value;
		Clone::clone(inner_val)
	}
	/// Zero-fee-commitment anchors have variable value, which is tracked here.
	pub fn set_value(&self, val: crate::custom_types::SatAmount) {
		self.inner.write().unwrap().value = val;
	}
	/// Creates a copy of this AnchorDescriptor: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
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
