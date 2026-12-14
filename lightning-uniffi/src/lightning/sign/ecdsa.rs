// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Defines ECDSA-specific signer types.

/// A trait to sign Lightning channel transactions as described in
/// [BOLT 3](https://github.com/lightning/bolts/blob/master/03-transactions.md).
///
/// Signing services could be implemented on a hardware wallet and should implement signing
/// policies in order to be secure. Please refer to the [VLS Policy
/// Controls](https://gitlab.com/lightning-signer/validating-lightning-signer/-/blob/main/docs/policy-controls.md)
/// for an example of such policies.
///
/// Like [`ChannelSigner`], many of the methods allow errors to be returned to support async
/// signing. In such cases, the signing operation can be replayed by calling
/// [`ChannelManager::signer_unblocked`] or [`ChainMonitor::signer_unblocked`] (see individual
/// method documentation for which method should be called) once the result is ready, at which
/// point the channel operation will resume.
///
/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
/// [`ChainMonitor::signer_unblocked`]: crate::chain::chainmonitor::ChainMonitor::signer_unblocked
///
/// (This is the interface implementations of EcdsaChannelSigner written against these bindings implement. An
/// implementation is wrapped in an [`AnyEcdsaChannelSigner`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyEcdsaChannelSigner`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait EcdsaChannelSigner: Send + Sync {
	/// Gets the per-commitment point for a specific commitment number
	///
	/// Note that the commitment number starts at `(1 << 48) - 1` and counts backwards.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a new
	/// commitment point and should be retried later. Once the signer is ready to provide a new
	/// commitment point after previously returning an `Err`, [`ChannelManager::signer_unblocked`]
	/// must be called.
	///
	/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
	fn get_per_commitment_point(&self, idx: u64) -> Result<bitcoin::secp256k1::PublicKey, crate::UnitError>;
	/// Gets the commitment secret for a specific commitment number as part of the revocation process
	///
	/// An external signer implementation should error here if the commitment was already signed
	/// and should refuse to sign it in the future.
	///
	/// May be called more than once for the same index.
	///
	/// Note that the commitment number starts at `(1 << 48) - 1` and counts backwards.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
	fn release_commitment_secret(&self, idx: u64) -> Result<crate::custom_types::Bytes32, crate::UnitError>;
	/// Validate the counterparty's signatures on the holder commitment transaction and HTLCs.
	///
	/// This is required in order for the signer to make sure that releasing a commitment
	/// secret won't leave us without a broadcastable holder transaction.
	/// Policy checks should be implemented in this function, including checking the amount
	/// sent to us and checking the HTLCs.
	///
	/// The preimages of outbound HTLCs that were fulfilled since the last commitment are provided.
	/// A validating signer should ensure that an HTLC output is removed only when the matching
	/// preimage is provided, or when the value to holder is restored.
	///
	/// Note that all the relevant preimages will be provided, but there may also be additional
	/// irrelevant or duplicate preimages.
	///
	/// This method is *not* asynchronous. If an `Err` is returned, the channel will be immediately
	/// closed. If you wish to make this operation asynchronous, you should instead return `Ok(())`
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn validate_holder_commitment(&self, holder_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), crate::UnitError>;
	/// Validate the counterparty's revocation.
	///
	/// This is required in order for the signer to make sure that the state has moved
	/// forward and it is safe to sign the next counterparty commitment.
	///
	/// This method is *not* asynchronous. If an `Err` is returned, the channel will be immediately
	/// closed. If you wish to make this operation asynchronous, you should instead return `Ok(())`
	/// and pause future signing operations until this validation completes.
	fn validate_counterparty_revocation(&self, idx: u64, secret: bitcoin::secp256k1::SecretKey) -> Result<(), crate::UnitError>;
	/// Returns the holder channel public keys and basepoints. This should only be called once
	/// during channel creation and as such implementations are allowed undefined behavior if
	/// called more than once.
	///
	/// This method is *not* asynchronous. Instead, the value must be computed locally or in
	/// advance and cached.
	fn pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>;
	/// Returns a new funding pubkey (i.e. our public which is used in a 2-of-2 with the
	/// counterparty's key to to lock the funds on-chain) for a spliced channel.
	///
	/// `splice_parent_funding_txid` can be used to compute a tweak with which to rotate the base
	/// key (which will then be available later in signing operations via
	/// [`ChannelTransactionParameters::splice_parent_funding_txid`]).
	///
	/// This method is *not* asynchronous. Instead, the value must be cached locally.
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid) -> bitcoin::secp256k1::PublicKey;
	/// Returns an arbitrary identifier describing the set of keys which are provided back to you in
	/// some [`SpendableOutputDescriptor`] types. This should be sufficient to identify this
	/// [`EcdsaChannelSigner`] object uniquely and lookup or re-derive its keys.
	///
	/// This method is *not* asynchronous. Instead, the value must be cached locally.
	fn channel_keys_id(&self) -> crate::custom_types::Bytes32;
	/// Create a signature for a counterparty's commitment transaction and associated HTLC transactions.
	///
	/// Policy checks should be implemented in this function, including checking the amount
	/// sent to us and checking the HTLCs.
	///
	/// The preimages of outbound and inbound HTLCs that were fulfilled since the last commitment
	/// are provided. A validating signer should ensure that an outbound HTLC output is removed
	/// only when the matching preimage is provided and after the corresponding inbound HTLC has
	/// been removed for forwarded payments.
	///
	/// Note that all the relevant preimages will be provided, but there may also be additional
	/// irrelevant or duplicate preimages.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn sign_counterparty_commitment(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, commitment_tx: std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction>, inbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<crate::tuples::TupleECDSASignatureVecECDSASignature, crate::UnitError>;
	/// Creates a signature for a holder's commitment transaction.
	///
	/// This will be called
	/// - with a non-revoked `commitment_tx`.
	/// - with the latest `commitment_tx` when we initiate a force-close.
	///
	/// This may be called multiple times for the same transaction.
	///
	/// An external signer implementation should check that the commitment has not been revoked.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelMonitor::signer_unblocked`] must be called on its
	/// monitor or [`ChainMonitor::signer_unblocked`] called to attempt unblocking all monitors.
	///
	/// [`ChannelMonitor::signer_unblocked`]: crate::chain::channelmonitor::ChannelMonitor::signer_unblocked
	/// [`ChainMonitor::signer_unblocked`]: crate::chain::chainmonitor::ChainMonitor::signer_unblocked
	fn sign_holder_commitment(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, commitment_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Create a signature for the given input in a transaction spending an HTLC transaction output
	/// or a commitment transaction `to_local` output when our counterparty broadcasts an old state.
	///
	/// A justice transaction may claim multiple outputs at the same time if timelocks are
	/// similar, but only a signature for the input at index `input` should be signed for here.
	/// It may be called multiple times for same output(s) if a fee-bump is needed with regards
	/// to an upcoming timelock expiration.
	///
	/// Amount is value of the output spent by this input, committed to in the BIP 143 signature.
	///
	/// `per_commitment_key` is revocation secret which was provided by our counterparty when they
	/// revoked the state which they eventually broadcast. It's not a _holder_ secret key and does
	/// not allow the spending of any funds by itself (you need our holder `revocation_secret` to do
	/// so).
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn sign_justice_revoked_output(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, justice_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_key: bitcoin::secp256k1::SecretKey) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Create a signature for the given input in a transaction spending a commitment transaction
	/// HTLC output when our counterparty broadcasts an old state.
	///
	/// A justice transaction may claim multiple outputs at the same time if timelocks are
	/// similar, but only a signature for the input at index `input` should be signed for here.
	/// It may be called multiple times for same output(s) if a fee-bump is needed with regards
	/// to an upcoming timelock expiration.
	///
	/// `amount` is the value of the output spent by this input, committed to in the BIP 143
	/// signature.
	///
	/// `per_commitment_key` is revocation secret which was provided by our counterparty when they
	/// revoked the state which they eventually broadcast. It's not a _holder_ secret key and does
	/// not allow the spending of any funds by itself (you need our holder revocation_secret to do
	/// so).
	///
	/// `htlc` holds HTLC elements (hash, timelock), thus changing the format of the witness script
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn sign_justice_revoked_htlc(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, justice_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_key: bitcoin::secp256k1::SecretKey, htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Computes the signature for a commitment transaction's HTLC output used as an input within
	/// `htlc_tx`, which spends the commitment transaction at index `input`. The signature returned
	/// must be be computed using [`EcdsaSighashType::All`].
	///
	/// Note that this may be called for HTLCs in the penultimate commitment transaction if a
	/// [`ChannelMonitor`] [replica](https://github.com/lightningdevkit/rust-lightning/blob/main/GLOSSARY.md#monitor-replicas)
	/// broadcasts it before receiving the update for the latest commitment transaction.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelMonitor::signer_unblocked`] must be called on its
	/// monitor or [`ChainMonitor::signer_unblocked`] called to attempt unblocking all monitors.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn sign_holder_htlc_transaction(&self, htlc_tx: bitcoin::transaction::Transaction, input: u64, htlc_descriptor: std::sync::Arc<crate::lightning::sign::HTLCDescriptor>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Create a signature for a claiming transaction for a HTLC output on a counterparty's commitment
	/// transaction, either offered or received.
	///
	/// Such a transaction may claim multiples offered outputs at same time if we know the
	/// preimage for each when we create it, but only the input at index `input` should be
	/// signed for here. It may be called multiple times for same output(s) if a fee-bump is
	/// needed with regards to an upcoming timelock expiration.
	///
	/// `witness_script` is either an offered or received script as defined in BOLT3 for HTLC
	/// outputs.
	///
	/// `amount` is value of the output spent by this input, committed to in the BIP 143 signature.
	///
	/// `per_commitment_point` is the dynamic point corresponding to the channel state
	/// detected onchain. It has been generated by our counterparty and is used to derive
	/// channel state keys, which are then included in the witness script and committed to in the
	/// BIP 143 signature.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn sign_counterparty_htlc_transaction(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, htlc_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_point: bitcoin::secp256k1::PublicKey, htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Create a signature for a (proposed) closing transaction.
	///
	/// Note that, due to rounding, there may be one \"missing\" satoshi, and either party may have
	/// chosen to forgo their output as dust.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
	fn sign_closing_transaction(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, closing_tx: std::sync::Arc<crate::lightning::ln::chan_utils::ClosingTransaction>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Computes the signature for a commitment transaction's keyed anchor output used as an
	/// input within `anchor_tx`, which spends the commitment transaction, at index `input`.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelMonitor::signer_unblocked`] must be called on its
	/// monitor or [`ChainMonitor::signer_unblocked`] called to attempt unblocking all monitors.
	///
	/// [`ChannelMonitor::signer_unblocked`]: crate::chain::channelmonitor::ChannelMonitor::signer_unblocked
	/// [`ChainMonitor::signer_unblocked`]: crate::chain::chainmonitor::ChainMonitor::signer_unblocked
	fn sign_holder_keyed_anchor_input(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, anchor_tx: bitcoin::transaction::Transaction, input: u64) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Signs a channel announcement message with our funding key proving it comes from one of the
	/// channel participants.
	///
	/// Channel announcements also require a signature from each node's network key. Our node
	/// signature is computed through [`NodeSigner::sign_gossip_message`].
	///
	/// This method is *not* asynchronous. If an `Err` is returned, the channel will not be
	/// publicly announced and our counterparty may (though likely will not) close the channel on
	/// us for violating the protocol.
	///
	/// [`NodeSigner::sign_gossip_message`]: crate::sign::NodeSigner::sign_gossip_message
	fn sign_channel_announcement_with_funding_key(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, msg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Signs the shared input of a splice transaction with our funding key.
	///
	/// In splicing, the previous funding transaction output is spent as the input of
	/// the new funding transaction, and is a 2-of-2 multisig.
	///
	/// `channel_parameters`: The [`ChannelTransactionParameters`] for the channel's current funding
	/// transaction that is being spent in the splice transaction to sign. A new set of
	/// [`ChannelTransactionParameters`] will become available for the new funding transaction.
	///
	/// `input_index`: The index of the input within the new funding transaction `tx`,
	///    spending the previous funding transaction's output
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn sign_splice_shared_input(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, tx: bitcoin::transaction::Transaction, input_index: u64) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of EcdsaChannelSigner, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct EcdsaChannelSignerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn EcdsaChannelSigner>,
}
impl lightning::sign::ChannelSigner for EcdsaChannelSignerAdapter {
	fn get_per_commitment_point(&self, idx: u64, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::PublicKey, ()> {
		let mut ret = self.inner.get_per_commitment_point(idx);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn release_commitment_secret(&self, idx: u64) -> Result<[u8; 32], ()> {
		let mut ret = self.inner.release_commitment_secret(idx);
		match ret {
			Ok(res) => Ok(res.0),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn validate_holder_commitment(&self, holder_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), ()> {
		let mut ret = self.inner.validate_holder_commitment(std::sync::Arc::new(crate::lightning::ln::chan_utils::HolderCommitmentTransaction { inner: std::sync::RwLock::new(Clone::clone(holder_tx)) }), outbound_htlc_preimages.into_iter().map(|inner_ret| inner_ret).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn validate_counterparty_revocation(&self, idx: u64, secret: &bitcoin::secp256k1::SecretKey) -> Result<(), ()> {
		let mut ret = self.inner.validate_counterparty_revocation(idx, Clone::clone(secret));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn pubkeys(&self, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> lightning::ln::chan_utils::ChannelPublicKeys {
		let mut ret = self.inner.pubkeys();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.inner.new_funding_pubkey(splice_parent_funding_txid);
		ret
	}
	fn channel_keys_id(&self) -> [u8; 32] {
		let mut ret = self.inner.channel_keys_id();
		ret.0
	}
}
impl lightning::sign::ecdsa::EcdsaChannelSigner for EcdsaChannelSignerAdapter {
	fn sign_counterparty_commitment(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, commitment_tx: &lightning::ln::chan_utils::CommitmentTransaction, inbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<(bitcoin::secp256k1::ecdsa::Signature, Vec<bitcoin::secp256k1::ecdsa::Signature>), ()> {
		let mut ret = self.inner.sign_counterparty_commitment(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(commitment_tx))) }), inbound_htlc_preimages.into_iter().map(|inner_ret| inner_ret).collect(), outbound_htlc_preimages.into_iter().map(|inner_ret| inner_ret).collect());
		match ret {
			Ok(res) => Ok({ let tuple_conv_val = res; (tuple_conv_val.a, tuple_conv_val.b.into_iter().map(|inner_arg| inner_arg).collect()) }),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_holder_commitment(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, commitment_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_holder_commitment(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), std::sync::Arc::new(crate::lightning::ln::chan_utils::HolderCommitmentTransaction { inner: std::sync::RwLock::new(Clone::clone(commitment_tx)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_justice_revoked_output(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, justice_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_key: &bitcoin::secp256k1::SecretKey, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_justice_revoked_output(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), Clone::clone(justice_tx), input as u64, amount, Clone::clone(per_commitment_key));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_justice_revoked_htlc(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, justice_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_key: &bitcoin::secp256k1::SecretKey, htlc: &lightning::ln::chan_utils::HTLCOutputInCommitment, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_justice_revoked_htlc(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), Clone::clone(justice_tx), input as u64, amount, Clone::clone(per_commitment_key), std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: std::sync::RwLock::new(Clone::clone(htlc)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_holder_htlc_transaction(&self, htlc_tx: &bitcoin::transaction::Transaction, input: usize, htlc_descriptor: &lightning::sign::HTLCDescriptor, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_holder_htlc_transaction(Clone::clone(htlc_tx), input as u64, std::sync::Arc::new(crate::lightning::sign::HTLCDescriptor { inner: std::sync::RwLock::new(Clone::clone(htlc_descriptor)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_counterparty_htlc_transaction(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, htlc_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_point: &bitcoin::secp256k1::PublicKey, htlc: &lightning::ln::chan_utils::HTLCOutputInCommitment, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_counterparty_htlc_transaction(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), Clone::clone(htlc_tx), input as u64, amount, Clone::clone(per_commitment_point), std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: std::sync::RwLock::new(Clone::clone(htlc)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_closing_transaction(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, closing_tx: &lightning::ln::chan_utils::ClosingTransaction, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_closing_transaction(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), std::sync::Arc::new(crate::lightning::ln::chan_utils::ClosingTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(closing_tx))) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_holder_keyed_anchor_input(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, anchor_tx: &bitcoin::transaction::Transaction, input: usize, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_holder_keyed_anchor_input(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), Clone::clone(anchor_tx), input as u64);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_channel_announcement_with_funding_key(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, msg: &lightning::ln::msgs::UnsignedChannelAnnouncement, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_channel_announcement_with_funding_key(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), std::sync::Arc::new(crate::lightning::ln::msgs::UnsignedChannelAnnouncement { inner: std::sync::RwLock::new(Clone::clone(msg)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_splice_shared_input(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, tx: &bitcoin::transaction::Transaction, input_index: usize, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_splice_shared_input(std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(channel_parameters))) }), Clone::clone(tx), input_index as u64);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of EcdsaChannelSigner an [`AnyEcdsaChannelSigner`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`EcdsaChannelSigner`] trait, called through its adapter.
/// This is what native code generic over a EcdsaChannelSigner is instantiated with (through the [`AnyEcdsaChannelSigner`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum EcdsaChannelSignerImpl {
	/// A [`crate::lightning::sign::InMemorySigner`]
	InMemorySigner(std::sync::Arc<crate::lightning::sign::InMemorySigner>),
	/// A (possibly foreign-language) implementation of [`EcdsaChannelSigner`]
	Foreign(EcdsaChannelSignerAdapter),
}
impl lightning::sign::ChannelSigner for EcdsaChannelSignerImpl {
	#[inline]
	fn get_per_commitment_point(&self, idx: u64, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::PublicKey, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ChannelSigner::get_per_commitment_point(&*this_impl.inner.read().unwrap(), idx, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ChannelSigner::get_per_commitment_point(this_impl, idx, secp_ctx),
		}
	}
	#[inline]
	fn release_commitment_secret(&self, idx: u64) -> Result<[u8; 32], ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ChannelSigner::release_commitment_secret(&*this_impl.inner.read().unwrap(), idx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ChannelSigner::release_commitment_secret(this_impl, idx),
		}
	}
	#[inline]
	fn validate_holder_commitment(&self, holder_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ChannelSigner::validate_holder_commitment(&*this_impl.inner.read().unwrap(), holder_tx, outbound_htlc_preimages),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ChannelSigner::validate_holder_commitment(this_impl, holder_tx, outbound_htlc_preimages),
		}
	}
	#[inline]
	fn validate_counterparty_revocation(&self, idx: u64, secret: &bitcoin::secp256k1::SecretKey) -> Result<(), ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ChannelSigner::validate_counterparty_revocation(&*this_impl.inner.read().unwrap(), idx, secret),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ChannelSigner::validate_counterparty_revocation(this_impl, idx, secret),
		}
	}
	#[inline]
	fn pubkeys(&self, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> lightning::ln::chan_utils::ChannelPublicKeys {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ChannelSigner::pubkeys(&*this_impl.inner.read().unwrap(), secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ChannelSigner::pubkeys(this_impl, secp_ctx),
		}
	}
	#[inline]
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> bitcoin::secp256k1::PublicKey {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ChannelSigner::new_funding_pubkey(&*this_impl.inner.read().unwrap(), splice_parent_funding_txid, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ChannelSigner::new_funding_pubkey(this_impl, splice_parent_funding_txid, secp_ctx),
		}
	}
	#[inline]
	fn channel_keys_id(&self) -> [u8; 32] {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ChannelSigner::channel_keys_id(&*this_impl.inner.read().unwrap()),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ChannelSigner::channel_keys_id(this_impl),
		}
	}
}
impl lightning::sign::ecdsa::EcdsaChannelSigner for EcdsaChannelSignerImpl {
	#[inline]
	fn sign_counterparty_commitment(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, commitment_tx: &lightning::ln::chan_utils::CommitmentTransaction, inbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<(bitcoin::secp256k1::ecdsa::Signature, Vec<bitcoin::secp256k1::ecdsa::Signature>), ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_commitment(&*this_impl.inner.read().unwrap(), channel_parameters, commitment_tx, inbound_htlc_preimages, outbound_htlc_preimages, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_commitment(this_impl, channel_parameters, commitment_tx, inbound_htlc_preimages, outbound_htlc_preimages, secp_ctx),
		}
	}
	#[inline]
	fn sign_holder_commitment(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, commitment_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_commitment(&*this_impl.inner.read().unwrap(), channel_parameters, commitment_tx, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_commitment(this_impl, channel_parameters, commitment_tx, secp_ctx),
		}
	}
	#[inline]
	fn sign_justice_revoked_output(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, justice_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_key: &bitcoin::secp256k1::SecretKey, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_output(&*this_impl.inner.read().unwrap(), channel_parameters, justice_tx, input, amount, per_commitment_key, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_output(this_impl, channel_parameters, justice_tx, input, amount, per_commitment_key, secp_ctx),
		}
	}
	#[inline]
	fn sign_justice_revoked_htlc(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, justice_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_key: &bitcoin::secp256k1::SecretKey, htlc: &lightning::ln::chan_utils::HTLCOutputInCommitment, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_htlc(&*this_impl.inner.read().unwrap(), channel_parameters, justice_tx, input, amount, per_commitment_key, htlc, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_htlc(this_impl, channel_parameters, justice_tx, input, amount, per_commitment_key, htlc, secp_ctx),
		}
	}
	#[inline]
	fn sign_holder_htlc_transaction(&self, htlc_tx: &bitcoin::transaction::Transaction, input: usize, htlc_descriptor: &lightning::sign::HTLCDescriptor, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_htlc_transaction(&*this_impl.inner.read().unwrap(), htlc_tx, input, htlc_descriptor, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_htlc_transaction(this_impl, htlc_tx, input, htlc_descriptor, secp_ctx),
		}
	}
	#[inline]
	fn sign_counterparty_htlc_transaction(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, htlc_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_point: &bitcoin::secp256k1::PublicKey, htlc: &lightning::ln::chan_utils::HTLCOutputInCommitment, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_htlc_transaction(&*this_impl.inner.read().unwrap(), channel_parameters, htlc_tx, input, amount, per_commitment_point, htlc, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_htlc_transaction(this_impl, channel_parameters, htlc_tx, input, amount, per_commitment_point, htlc, secp_ctx),
		}
	}
	#[inline]
	fn sign_closing_transaction(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, closing_tx: &lightning::ln::chan_utils::ClosingTransaction, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_closing_transaction(&*this_impl.inner.read().unwrap(), channel_parameters, closing_tx, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_closing_transaction(this_impl, channel_parameters, closing_tx, secp_ctx),
		}
	}
	#[inline]
	fn sign_holder_keyed_anchor_input(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, anchor_tx: &bitcoin::transaction::Transaction, input: usize, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_keyed_anchor_input(&*this_impl.inner.read().unwrap(), channel_parameters, anchor_tx, input, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_keyed_anchor_input(this_impl, channel_parameters, anchor_tx, input, secp_ctx),
		}
	}
	#[inline]
	fn sign_channel_announcement_with_funding_key(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, msg: &lightning::ln::msgs::UnsignedChannelAnnouncement, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_channel_announcement_with_funding_key(&*this_impl.inner.read().unwrap(), channel_parameters, msg, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_channel_announcement_with_funding_key(this_impl, channel_parameters, msg, secp_ctx),
		}
	}
	#[inline]
	fn sign_splice_shared_input(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, tx: &bitcoin::transaction::Transaction, input_index: usize, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		match self {
			EcdsaChannelSignerImpl::InMemorySigner(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_splice_shared_input(&*this_impl.inner.read().unwrap(), channel_parameters, tx, input_index, secp_ctx),
			EcdsaChannelSignerImpl::Foreign(this_impl) => lightning::sign::ecdsa::EcdsaChannelSigner::sign_splice_shared_input(this_impl, channel_parameters, tx, input_index, secp_ctx),
		}
	}
}

/// Some implementation of EcdsaChannelSigner: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`InMemorySigner`]) return this from
/// their `as_ecdsa_channel_signer` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`EcdsaChannelSigner`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyEcdsaChannelSigner` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the `AnyEcdsaChannelSigner`
/// itself right after passing it on. An implementation must not store an `AnyEcdsaChannelSigner` of
/// itself, nor anything else which holds it - directly or through other objects: neither would ever
/// be freed. Make the `AnyEcdsaChannelSigner` where it is passed instead. An implementation which
/// needs an object it was given to holds a weak reference (of its language) to the very object the
/// application keeps, or releases its reference at shutdown. See "Object lifetimes and reference
/// cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyEcdsaChannelSigner {
	/// The implementation held
	pub(crate) inner: EcdsaChannelSignerImpl,
}
impl core::ops::Deref for AnyEcdsaChannelSigner {
	type Target = EcdsaChannelSignerImpl;
	fn deref(&self) -> &EcdsaChannelSignerImpl { &self.inner }
}
impl lightning::sign::ChannelSigner for AnyEcdsaChannelSigner {
	#[inline]
	fn get_per_commitment_point(&self, idx: u64, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::PublicKey, ()> {
		lightning::sign::ChannelSigner::get_per_commitment_point(&self.inner, idx, secp_ctx)
	}
	#[inline]
	fn release_commitment_secret(&self, idx: u64) -> Result<[u8; 32], ()> {
		lightning::sign::ChannelSigner::release_commitment_secret(&self.inner, idx)
	}
	#[inline]
	fn validate_holder_commitment(&self, holder_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), ()> {
		lightning::sign::ChannelSigner::validate_holder_commitment(&self.inner, holder_tx, outbound_htlc_preimages)
	}
	#[inline]
	fn validate_counterparty_revocation(&self, idx: u64, secret: &bitcoin::secp256k1::SecretKey) -> Result<(), ()> {
		lightning::sign::ChannelSigner::validate_counterparty_revocation(&self.inner, idx, secret)
	}
	#[inline]
	fn pubkeys(&self, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> lightning::ln::chan_utils::ChannelPublicKeys {
		lightning::sign::ChannelSigner::pubkeys(&self.inner, secp_ctx)
	}
	#[inline]
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> bitcoin::secp256k1::PublicKey {
		lightning::sign::ChannelSigner::new_funding_pubkey(&self.inner, splice_parent_funding_txid, secp_ctx)
	}
	#[inline]
	fn channel_keys_id(&self) -> [u8; 32] {
		lightning::sign::ChannelSigner::channel_keys_id(&self.inner)
	}
}
impl lightning::sign::ecdsa::EcdsaChannelSigner for AnyEcdsaChannelSigner {
	#[inline]
	fn sign_counterparty_commitment(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, commitment_tx: &lightning::ln::chan_utils::CommitmentTransaction, inbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<(bitcoin::secp256k1::ecdsa::Signature, Vec<bitcoin::secp256k1::ecdsa::Signature>), ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_commitment(&self.inner, channel_parameters, commitment_tx, inbound_htlc_preimages, outbound_htlc_preimages, secp_ctx)
	}
	#[inline]
	fn sign_holder_commitment(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, commitment_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_commitment(&self.inner, channel_parameters, commitment_tx, secp_ctx)
	}
	#[inline]
	fn sign_justice_revoked_output(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, justice_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_key: &bitcoin::secp256k1::SecretKey, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_output(&self.inner, channel_parameters, justice_tx, input, amount, per_commitment_key, secp_ctx)
	}
	#[inline]
	fn sign_justice_revoked_htlc(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, justice_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_key: &bitcoin::secp256k1::SecretKey, htlc: &lightning::ln::chan_utils::HTLCOutputInCommitment, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_htlc(&self.inner, channel_parameters, justice_tx, input, amount, per_commitment_key, htlc, secp_ctx)
	}
	#[inline]
	fn sign_holder_htlc_transaction(&self, htlc_tx: &bitcoin::transaction::Transaction, input: usize, htlc_descriptor: &lightning::sign::HTLCDescriptor, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_htlc_transaction(&self.inner, htlc_tx, input, htlc_descriptor, secp_ctx)
	}
	#[inline]
	fn sign_counterparty_htlc_transaction(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, htlc_tx: &bitcoin::transaction::Transaction, input: usize, amount: u64, per_commitment_point: &bitcoin::secp256k1::PublicKey, htlc: &lightning::ln::chan_utils::HTLCOutputInCommitment, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_htlc_transaction(&self.inner, channel_parameters, htlc_tx, input, amount, per_commitment_point, htlc, secp_ctx)
	}
	#[inline]
	fn sign_closing_transaction(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, closing_tx: &lightning::ln::chan_utils::ClosingTransaction, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_closing_transaction(&self.inner, channel_parameters, closing_tx, secp_ctx)
	}
	#[inline]
	fn sign_holder_keyed_anchor_input(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, anchor_tx: &bitcoin::transaction::Transaction, input: usize, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_keyed_anchor_input(&self.inner, channel_parameters, anchor_tx, input, secp_ctx)
	}
	#[inline]
	fn sign_channel_announcement_with_funding_key(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, msg: &lightning::ln::msgs::UnsignedChannelAnnouncement, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_channel_announcement_with_funding_key(&self.inner, channel_parameters, msg, secp_ctx)
	}
	#[inline]
	fn sign_splice_shared_input(&self, channel_parameters: &lightning::ln::chan_utils::ChannelTransactionParameters, tx: &bitcoin::transaction::Transaction, input_index: usize, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		lightning::sign::ecdsa::EcdsaChannelSigner::sign_splice_shared_input(&self.inner, channel_parameters, tx, input_index, secp_ctx)
	}
}
#[uniffi::export]
impl AnyEcdsaChannelSigner {
	/// Wraps an implementation of the [`EcdsaChannelSigner`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyEcdsaChannelSigner` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn EcdsaChannelSigner>) -> Self {
		Self { inner: EcdsaChannelSignerImpl::Foreign(EcdsaChannelSignerAdapter { inner: implementation }) }
	}
	/// Gets the per-commitment point for a specific commitment number
	///
	/// Note that the commitment number starts at `(1 << 48) - 1` and counts backwards.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a new
	/// commitment point and should be retried later. Once the signer is ready to provide a new
	/// commitment point after previously returning an `Err`, [`ChannelManager::signer_unblocked`]
	/// must be called.
	///
	/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
	pub fn get_per_commitment_point(&self, idx: u64) -> Result<bitcoin::secp256k1::PublicKey, crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::get_per_commitment_point(&self.inner, idx, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Gets the commitment secret for a specific commitment number as part of the revocation process
	///
	/// An external signer implementation should error here if the commitment was already signed
	/// and should refuse to sign it in the future.
	///
	/// May be called more than once for the same index.
	///
	/// Note that the commitment number starts at `(1 << 48) - 1` and counts backwards.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
	pub fn release_commitment_secret(&self, idx: u64) -> Result<crate::custom_types::Bytes32, crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::release_commitment_secret(&self.inner, idx);
		match ret {
			Ok(res) => Ok(crate::custom_types::Bytes32(res)),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Validate the counterparty's signatures on the holder commitment transaction and HTLCs.
	///
	/// This is required in order for the signer to make sure that releasing a commitment
	/// secret won't leave us without a broadcastable holder transaction.
	/// Policy checks should be implemented in this function, including checking the amount
	/// sent to us and checking the HTLCs.
	///
	/// The preimages of outbound HTLCs that were fulfilled since the last commitment are provided.
	/// A validating signer should ensure that an HTLC output is removed only when the matching
	/// preimage is provided, or when the value to holder is restored.
	///
	/// Note that all the relevant preimages will be provided, but there may also be additional
	/// irrelevant or duplicate preimages.
	///
	/// This method is *not* asynchronous. If an `Err` is returned, the channel will be immediately
	/// closed. If you wish to make this operation asynchronous, you should instead return `Ok(())`
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn validate_holder_commitment(&self, holder_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::validate_holder_commitment(&self.inner, &*holder_tx.inner.read().unwrap(), outbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Validate the counterparty's revocation.
	///
	/// This is required in order for the signer to make sure that the state has moved
	/// forward and it is safe to sign the next counterparty commitment.
	///
	/// This method is *not* asynchronous. If an `Err` is returned, the channel will be immediately
	/// closed. If you wish to make this operation asynchronous, you should instead return `Ok(())`
	/// and pause future signing operations until this validation completes.
	pub fn validate_counterparty_revocation(&self, idx: u64, secret: bitcoin::secp256k1::SecretKey) -> Result<(), crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::validate_counterparty_revocation(&self.inner, idx, &secret);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns the holder channel public keys and basepoints. This should only be called once
	/// during channel creation and as such implementations are allowed undefined behavior if
	/// called more than once.
	///
	/// This method is *not* asynchronous. Instead, the value must be computed locally or in
	/// advance and cached.
	pub fn pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let mut ret = lightning::sign::ChannelSigner::pubkeys(&self.inner, &bitcoin::secp256k1::global::SECP256K1);
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(ret) })
	}
	/// Returns a new funding pubkey (i.e. our public which is used in a 2-of-2 with the
	/// counterparty's key to to lock the funds on-chain) for a spliced channel.
	///
	/// `splice_parent_funding_txid` can be used to compute a tweak with which to rotate the base
	/// key (which will then be available later in signing operations via
	/// [`ChannelTransactionParameters::splice_parent_funding_txid`]).
	///
	/// This method is *not* asynchronous. Instead, the value must be cached locally.
	pub fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid) -> bitcoin::secp256k1::PublicKey {
		let mut ret = lightning::sign::ChannelSigner::new_funding_pubkey(&self.inner, splice_parent_funding_txid, &bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Returns an arbitrary identifier describing the set of keys which are provided back to you in
	/// some [`SpendableOutputDescriptor`] types. This should be sufficient to identify this
	/// [`EcdsaChannelSigner`] object uniquely and lookup or re-derive its keys.
	///
	/// This method is *not* asynchronous. Instead, the value must be cached locally.
	pub fn channel_keys_id(&self) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::ChannelSigner::channel_keys_id(&self.inner);
		crate::custom_types::Bytes32(ret)
	}
	/// Create a signature for a counterparty's commitment transaction and associated HTLC transactions.
	///
	/// Policy checks should be implemented in this function, including checking the amount
	/// sent to us and checking the HTLCs.
	///
	/// The preimages of outbound and inbound HTLCs that were fulfilled since the last commitment
	/// are provided. A validating signer should ensure that an outbound HTLC output is removed
	/// only when the matching preimage is provided and after the corresponding inbound HTLC has
	/// been removed for forwarded payments.
	///
	/// Note that all the relevant preimages will be provided, but there may also be additional
	/// irrelevant or duplicate preimages.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn sign_counterparty_commitment(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, commitment_tx: std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction>, inbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<crate::tuples::TupleECDSASignatureVecECDSASignature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_commitment(&self.inner, &**channel_parameters.inner.read().unwrap(), &**commitment_tx.inner.read().unwrap(), inbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect(), outbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleECDSASignatureVecECDSASignature { a: orig_a, b: orig_b.into_iter().map(|inner_ret| inner_ret).collect(), } }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Creates a signature for a holder's commitment transaction.
	///
	/// This will be called
	/// - with a non-revoked `commitment_tx`.
	/// - with the latest `commitment_tx` when we initiate a force-close.
	///
	/// This may be called multiple times for the same transaction.
	///
	/// An external signer implementation should check that the commitment has not been revoked.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelMonitor::signer_unblocked`] must be called on its
	/// monitor or [`ChainMonitor::signer_unblocked`] called to attempt unblocking all monitors.
	///
	/// [`ChannelMonitor::signer_unblocked`]: crate::chain::channelmonitor::ChannelMonitor::signer_unblocked
	/// [`ChainMonitor::signer_unblocked`]: crate::chain::chainmonitor::ChainMonitor::signer_unblocked
	pub fn sign_holder_commitment(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, commitment_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_commitment(&self.inner, &**channel_parameters.inner.read().unwrap(), &*commitment_tx.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Create a signature for the given input in a transaction spending an HTLC transaction output
	/// or a commitment transaction `to_local` output when our counterparty broadcasts an old state.
	///
	/// A justice transaction may claim multiple outputs at the same time if timelocks are
	/// similar, but only a signature for the input at index `input` should be signed for here.
	/// It may be called multiple times for same output(s) if a fee-bump is needed with regards
	/// to an upcoming timelock expiration.
	///
	/// Amount is value of the output spent by this input, committed to in the BIP 143 signature.
	///
	/// `per_commitment_key` is revocation secret which was provided by our counterparty when they
	/// revoked the state which they eventually broadcast. It's not a _holder_ secret key and does
	/// not allow the spending of any funds by itself (you need our holder `revocation_secret` to do
	/// so).
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn sign_justice_revoked_output(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, justice_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_key: bitcoin::secp256k1::SecretKey) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_output(&self.inner, &**channel_parameters.inner.read().unwrap(), &justice_tx, input as usize, amount, &per_commitment_key, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Create a signature for the given input in a transaction spending a commitment transaction
	/// HTLC output when our counterparty broadcasts an old state.
	///
	/// A justice transaction may claim multiple outputs at the same time if timelocks are
	/// similar, but only a signature for the input at index `input` should be signed for here.
	/// It may be called multiple times for same output(s) if a fee-bump is needed with regards
	/// to an upcoming timelock expiration.
	///
	/// `amount` is the value of the output spent by this input, committed to in the BIP 143
	/// signature.
	///
	/// `per_commitment_key` is revocation secret which was provided by our counterparty when they
	/// revoked the state which they eventually broadcast. It's not a _holder_ secret key and does
	/// not allow the spending of any funds by itself (you need our holder revocation_secret to do
	/// so).
	///
	/// `htlc` holds HTLC elements (hash, timelock), thus changing the format of the witness script
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn sign_justice_revoked_htlc(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, justice_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_key: bitcoin::secp256k1::SecretKey, htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_htlc(&self.inner, &**channel_parameters.inner.read().unwrap(), &justice_tx, input as usize, amount, &per_commitment_key, &*htlc.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Computes the signature for a commitment transaction's HTLC output used as an input within
	/// `htlc_tx`, which spends the commitment transaction at index `input`. The signature returned
	/// must be be computed using [`EcdsaSighashType::All`].
	///
	/// Note that this may be called for HTLCs in the penultimate commitment transaction if a
	/// [`ChannelMonitor`] [replica](https://github.com/lightningdevkit/rust-lightning/blob/main/GLOSSARY.md#monitor-replicas)
	/// broadcasts it before receiving the update for the latest commitment transaction.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelMonitor::signer_unblocked`] must be called on its
	/// monitor or [`ChainMonitor::signer_unblocked`] called to attempt unblocking all monitors.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn sign_holder_htlc_transaction(&self, htlc_tx: bitcoin::transaction::Transaction, input: u64, htlc_descriptor: std::sync::Arc<crate::lightning::sign::HTLCDescriptor>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_htlc_transaction(&self.inner, &htlc_tx, input as usize, &*htlc_descriptor.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Create a signature for a claiming transaction for a HTLC output on a counterparty's commitment
	/// transaction, either offered or received.
	///
	/// Such a transaction may claim multiples offered outputs at same time if we know the
	/// preimage for each when we create it, but only the input at index `input` should be
	/// signed for here. It may be called multiple times for same output(s) if a fee-bump is
	/// needed with regards to an upcoming timelock expiration.
	///
	/// `witness_script` is either an offered or received script as defined in BOLT3 for HTLC
	/// outputs.
	///
	/// `amount` is value of the output spent by this input, committed to in the BIP 143 signature.
	///
	/// `per_commitment_point` is the dynamic point corresponding to the channel state
	/// detected onchain. It has been generated by our counterparty and is used to derive
	/// channel state keys, which are then included in the witness script and committed to in the
	/// BIP 143 signature.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn sign_counterparty_htlc_transaction(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, htlc_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_point: bitcoin::secp256k1::PublicKey, htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_htlc_transaction(&self.inner, &**channel_parameters.inner.read().unwrap(), &htlc_tx, input as usize, amount, &per_commitment_point, &*htlc.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Create a signature for a (proposed) closing transaction.
	///
	/// Note that, due to rounding, there may be one \"missing\" satoshi, and either party may have
	/// chosen to forgo their output as dust.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
	pub fn sign_closing_transaction(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, closing_tx: std::sync::Arc<crate::lightning::ln::chan_utils::ClosingTransaction>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_closing_transaction(&self.inner, &**channel_parameters.inner.read().unwrap(), &**closing_tx.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Computes the signature for a commitment transaction's keyed anchor output used as an
	/// input within `anchor_tx`, which spends the commitment transaction, at index `input`.
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelMonitor::signer_unblocked`] must be called on its
	/// monitor or [`ChainMonitor::signer_unblocked`] called to attempt unblocking all monitors.
	///
	/// [`ChannelMonitor::signer_unblocked`]: crate::chain::channelmonitor::ChannelMonitor::signer_unblocked
	/// [`ChainMonitor::signer_unblocked`]: crate::chain::chainmonitor::ChainMonitor::signer_unblocked
	pub fn sign_holder_keyed_anchor_input(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, anchor_tx: bitcoin::transaction::Transaction, input: u64) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_keyed_anchor_input(&self.inner, &**channel_parameters.inner.read().unwrap(), &anchor_tx, input as usize, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Signs a channel announcement message with our funding key proving it comes from one of the
	/// channel participants.
	///
	/// Channel announcements also require a signature from each node's network key. Our node
	/// signature is computed through [`NodeSigner::sign_gossip_message`].
	///
	/// This method is *not* asynchronous. If an `Err` is returned, the channel will not be
	/// publicly announced and our counterparty may (though likely will not) close the channel on
	/// us for violating the protocol.
	///
	/// [`NodeSigner::sign_gossip_message`]: crate::sign::NodeSigner::sign_gossip_message
	pub fn sign_channel_announcement_with_funding_key(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, msg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_channel_announcement_with_funding_key(&self.inner, &**channel_parameters.inner.read().unwrap(), &*msg.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Signs the shared input of a splice transaction with our funding key.
	///
	/// In splicing, the previous funding transaction output is spent as the input of
	/// the new funding transaction, and is a 2-of-2 multisig.
	///
	/// `channel_parameters`: The [`ChannelTransactionParameters`] for the channel's current funding
	/// transaction that is being spent in the splice transaction to sign. A new set of
	/// [`ChannelTransactionParameters`] will become available for the new funding transaction.
	///
	/// `input_index`: The index of the input within the new funding transaction `tx`,
	///    spending the previous funding transaction's output
	///
	/// An `Err` can be returned to signal that the signer is unavailable/cannot produce a valid
	/// signature and should be retried later. Once the signer is ready to provide a signature after
	/// previously returning an `Err`, [`ChannelManager::signer_unblocked`] must be called.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn sign_splice_shared_input(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, tx: bitcoin::transaction::Transaction, input_index: u64) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_splice_shared_input(&self.inner, &**channel_parameters.inner.read().unwrap(), &tx, input_index as usize, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}
