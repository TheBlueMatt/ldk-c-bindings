// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Provides keys to LDK and defines some useful objects describing spendable on-chain outputs.
//!
//! The provided output descriptors follow a custom LDK data format and are currently not fully
//! compatible with Bitcoin Core output descriptors.
pub mod ecdsa;
pub mod tx_builder;

/// Information about a spendable output to a P2WSH script.
///
/// See [`SpendableOutputDescriptor::DelayedPaymentOutput`] for more details on how to spend this.
#[derive(uniffi::Object)]
pub struct DelayedPaymentOutputDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::DelayedPaymentOutputDescriptor,
}
#[uniffi::export]
impl DelayedPaymentOutputDescriptor {
	/// Constructs a new DelayedPaymentOutputDescriptor given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>, per_commitment_point_arg: bitcoin::secp256k1::PublicKey, to_self_delay_arg: u16, output_arg: bitcoin::transaction::TxOut, revocation_pubkey_arg: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>, channel_keys_id_arg: Vec<u8>, channel_value_satoshis_arg: u64, channel_transaction_parameters_arg: Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::sign::DelayedPaymentOutputDescriptor {
			outpoint: Clone::clone(&outpoint_arg.inner),
			per_commitment_point: per_commitment_point_arg,
			to_self_delay: to_self_delay_arg,
			output: output_arg,
			revocation_pubkey: Clone::clone(&revocation_pubkey_arg.inner),
			channel_keys_id: channel_keys_id_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
			channel_value_satoshis: channel_value_satoshis_arg,
			channel_transaction_parameters: channel_transaction_parameters_arg.map(|inner_arg| Clone::clone(&inner_arg.inner)),
		} })
	}
	/// Serialize the DelayedPaymentOutputDescriptor object into a byte array which can be read by DelayedPaymentOutputDescriptor::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a DelayedPaymentOutputDescriptor from a byte array, created by DelayedPaymentOutputDescriptor::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::sign::DelayedPaymentOutputDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(DelayedPaymentOutputDescriptor { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The outpoint which is spendable.
	pub fn get_outpoint(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let inner_val = &self.inner.outpoint;
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: Clone::clone(inner_val) })
	}
	/// Per commitment point to derive the delayed payment key by key holder.
	pub fn get_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The `nSequence` value which must be set in the spending input to satisfy the `OP_CSV` in
	/// the witness_script.
	pub fn get_to_self_delay(&self) -> u16 {
		let inner_val = &self.inner.to_self_delay;
		*inner_val
	}
	/// The output which is referenced by the given outpoint.
	pub fn get_output(&self) -> bitcoin::transaction::TxOut {
		let inner_val = &self.inner.output;
		Clone::clone(inner_val)
	}
	/// The revocation point specific to the commitment transaction which was broadcast. Used to
	/// derive the witnessScript for this output.
	pub fn get_revocation_pubkey(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey> {
		let inner_val = &self.inner.revocation_pubkey;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::RevocationKey { inner: Clone::clone(inner_val) })
	}
	/// Arbitrary identification information returned by a call to [`ChannelSigner::channel_keys_id`].
	/// This may be useful in re-deriving keys used in the channel to spend the output.
	pub fn get_channel_keys_id(&self) -> Vec<u8> {
		let inner_val = &self.inner.channel_keys_id;
		inner_val.to_vec()
	}
	/// The value of the channel which this output originated from, possibly indirectly.
	pub fn get_channel_value_satoshis(&self) -> u64 {
		let inner_val = &self.inner.channel_value_satoshis;
		*inner_val
	}
	/// The channel public keys and other parameters needed to generate a spending transaction or
	/// to provide to a signer.
	///
	/// Added as optional, but always `Some` if the descriptor was produced in v0.0.123 or later.
	pub fn get_channel_transaction_parameters(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>> {
		let inner_val = &self.inner.channel_transaction_parameters;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: Clone::clone(inner_val) }))
	}
}

/// Information about a spendable output to our \"payment key\".
///
/// See [`SpendableOutputDescriptor::StaticPaymentOutput`] for more details on how to spend this.
#[derive(uniffi::Object)]
pub struct StaticPaymentOutputDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::StaticPaymentOutputDescriptor,
}
#[uniffi::export]
impl StaticPaymentOutputDescriptor {
	/// Constructs a new StaticPaymentOutputDescriptor given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>, output_arg: bitcoin::transaction::TxOut, channel_keys_id_arg: Vec<u8>, channel_value_satoshis_arg: u64, channel_transaction_parameters_arg: Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::sign::StaticPaymentOutputDescriptor {
			outpoint: Clone::clone(&outpoint_arg.inner),
			output: output_arg,
			channel_keys_id: channel_keys_id_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
			channel_value_satoshis: channel_value_satoshis_arg,
			channel_transaction_parameters: channel_transaction_parameters_arg.map(|inner_arg| Clone::clone(&inner_arg.inner)),
		} })
	}
	/// Serialize the StaticPaymentOutputDescriptor object into a byte array which can be read by StaticPaymentOutputDescriptor::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a StaticPaymentOutputDescriptor from a byte array, created by StaticPaymentOutputDescriptor::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::sign::StaticPaymentOutputDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(StaticPaymentOutputDescriptor { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The outpoint which is spendable.
	pub fn get_outpoint(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let inner_val = &self.inner.outpoint;
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: Clone::clone(inner_val) })
	}
	/// The output which is referenced by the given outpoint.
	pub fn get_output(&self) -> bitcoin::transaction::TxOut {
		let inner_val = &self.inner.output;
		Clone::clone(inner_val)
	}
	/// Arbitrary identification information returned by a call to [`ChannelSigner::channel_keys_id`].
	/// This may be useful in re-deriving keys used in the channel to spend the output.
	pub fn get_channel_keys_id(&self) -> Vec<u8> {
		let inner_val = &self.inner.channel_keys_id;
		inner_val.to_vec()
	}
	/// The value of the channel which this transactions spends.
	pub fn get_channel_value_satoshis(&self) -> u64 {
		let inner_val = &self.inner.channel_value_satoshis;
		*inner_val
	}
	/// The necessary channel parameters that need to be provided to the signer.
	///
	/// Added as optional, but always `Some` if the descriptor was produced in v0.0.117 or later.
	pub fn get_channel_transaction_parameters(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>> {
		let inner_val = &self.inner.channel_transaction_parameters;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: Clone::clone(inner_val) }))
	}
	/// Returns the `witness_script` of the spendable output.
	///
	/// Note that this will only return `Some` for [`StaticPaymentOutputDescriptor`]s that
	/// originated from an anchor outputs channel, as they take the form of a P2WSH script.
	pub fn witness_script(&self) -> Option<bitcoin::script::ScriptBuf> {
		let mut ret = self.inner.witness_script();
		ret.map(|inner_ret| inner_ret)
	}
	/// The maximum length a well-formed witness spending one of these should have.
	///
	/// Note: If you have the `grind_signatures` feature enabled, this will be at least 1 byte
	/// shorter.
	pub fn max_witness_length(&self) -> u64 {
		let mut ret = self.inner.max_witness_length();
		ret
	}
	/// Returns true if spending this output requires a transaction with a CheckSequenceVerify
	/// value of at least 1.
	pub fn needs_csv_1_for_spend(&self) -> bool {
		let mut ret = self.inner.needs_csv_1_for_spend();
		ret
	}
}

/// Describes the necessary information to spend a spendable output.
///
/// When on-chain outputs are created by LDK (which our counterparty is not able to claim at any
/// point in the future) a [`SpendableOutputs`] event is generated which you must track and be able
/// to spend on-chain. The information needed to do this is provided in this enum, including the
/// outpoint describing which `txid` and output `index` is available, the full output which exists
/// at that `txid`/`index`, and any keys or other information required to sign.
///
/// [`SpendableOutputs`]: crate::events::Event::SpendableOutputs
#[derive(Clone, uniffi::Enum)]
pub enum SpendableOutputDescriptor {
	/// An output to a script which was provided via [`SignerProvider`] directly, either from
	/// [`get_destination_script`] or [`get_shutdown_scriptpubkey`], thus you should already
	/// know how to spend it. No secret keys are provided as LDK was never given any key.
	/// These may include outputs from a transaction punishing our counterparty or claiming an HTLC
	/// on-chain using the payment preimage or after it has timed out.
	///
	/// [`get_shutdown_scriptpubkey`]: SignerProvider::get_shutdown_scriptpubkey
	/// [`get_destination_script`]: SignerProvider::get_shutdown_scriptpubkey
	StaticOutput {
		/// The outpoint which is spendable.
		outpoint: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>,
		/// The output which is referenced by the given outpoint.
		output: bitcoin::transaction::TxOut,
		/// The `channel_keys_id` for the channel which this output came from.
		///
		/// For channels which were generated on LDK 0.0.119 or later, this is the value which was
		/// passed to the [`SignerProvider::get_destination_script`] call which provided this
		/// output script.
		///
		/// For channels which were generated prior to LDK 0.0.119, no such argument existed,
		///
		/// (documentation truncated - see the rust-lightning documentation)
		channel_keys_id: Option<Vec<u8>>,
	},
	/// An output to a P2WSH script which can be spent with a single signature after an `OP_CSV`
	/// delay.
	///
	/// The witness in the spending input should be:
	/// ```bitcoin
	/// <BIP 143 signature> <empty vector> (MINIMALIF standard rule) <provided witnessScript>
	/// ```
	///
	/// Note that the `nSequence` field in the spending input must be set to
	/// [`DelayedPaymentOutputDescriptor::to_self_delay`] (which means the transaction is not
	/// broadcastable until at least [`DelayedPaymentOutputDescriptor::to_self_delay`] blocks after
	/// the outpoint confirms, see [BIP
	///
	/// (documentation truncated - see the rust-lightning documentation)
	DelayedPaymentOutput(std::sync::Arc<crate::lightning::sign::DelayedPaymentOutputDescriptor>),
	/// An output spendable exclusively by our payment key (i.e., the private key that corresponds
	/// to the `payment_point` in [`ChannelSigner::pubkeys`]). The output type depends on the
	/// channel type negotiated.
	///
	/// On an anchor outputs channel, the witness in the spending input is:
	/// ```bitcoin
	/// <BIP 143 signature> <witness script>
	/// ```
	///
	/// Otherwise, it is:
	/// ```bitcoin
	/// <BIP 143 signature> <payment key>
	/// ```
	///
	/// These are generally the result of our counterparty having broadcast the current state,
	///
	/// (documentation truncated - see the rust-lightning documentation)
	StaticPaymentOutput(std::sync::Arc<crate::lightning::sign::StaticPaymentOutputDescriptor>),
}
impl SpendableOutputDescriptor {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::sign::SpendableOutputDescriptor) -> Self {
		match native {
			lightning::sign::SpendableOutputDescriptor::StaticOutput { outpoint, output, channel_keys_id, .. } => SpendableOutputDescriptor::StaticOutput {
				outpoint: std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: Clone::clone(outpoint) }),
				output: Clone::clone(output),
				channel_keys_id: channel_keys_id.as_ref().map(|inner_val| inner_val.to_vec()),
			},
			lightning::sign::SpendableOutputDescriptor::DelayedPaymentOutput(orig_a, ..) => SpendableOutputDescriptor::DelayedPaymentOutput(std::sync::Arc::new(crate::lightning::sign::DelayedPaymentOutputDescriptor { inner: Clone::clone(orig_a) })),
			lightning::sign::SpendableOutputDescriptor::StaticPaymentOutput(orig_a, ..) => SpendableOutputDescriptor::StaticPaymentOutput(std::sync::Arc::new(crate::lightning::sign::StaticPaymentOutputDescriptor { inner: Clone::clone(orig_a) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SpendableOutputDescriptor are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> Result<lightning::sign::SpendableOutputDescriptor, crate::LdkError> {
		match self {
			SpendableOutputDescriptor::StaticOutput { outpoint, output, channel_keys_id, } => Ok(lightning::sign::SpendableOutputDescriptor::StaticOutput {
				outpoint: Clone::clone(&outpoint.inner),
				output: output,
				channel_keys_id: channel_keys_id.map(|inner_arg| -> Result<_, crate::LdkError> { Ok(inner_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?) }).transpose()?,
			}),
			SpendableOutputDescriptor::DelayedPaymentOutput(orig_a) => Ok(lightning::sign::SpendableOutputDescriptor::DelayedPaymentOutput(Clone::clone(&orig_a.inner))),
			SpendableOutputDescriptor::StaticPaymentOutput(orig_a) => Ok(lightning::sign::SpendableOutputDescriptor::StaticPaymentOutput(Clone::clone(&orig_a.inner))),
		}
	}
}

/// The parameters required to derive a channel signer via [`SignerProvider`].
#[derive(uniffi::Object)]
pub struct ChannelDerivationParameters {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::ChannelDerivationParameters,
}
#[uniffi::export]
impl ChannelDerivationParameters {
	/// Constructs a new ChannelDerivationParameters given each field
	#[uniffi::constructor]
	pub fn new(value_satoshis_arg: u64, keys_id_arg: Vec<u8>, transaction_parameters_arg: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::sign::ChannelDerivationParameters {
			value_satoshis: value_satoshis_arg,
			keys_id: keys_id_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
			transaction_parameters: Clone::clone(&transaction_parameters_arg.inner),
		} })
	}
	/// Serialize the ChannelDerivationParameters object into a byte array which can be read by ChannelDerivationParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ChannelDerivationParameters from a byte array, created by ChannelDerivationParameters::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::sign::ChannelDerivationParameters as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ChannelDerivationParameters { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The value in satoshis of the channel we're attempting to spend the anchor output of.
	pub fn get_value_satoshis(&self) -> u64 {
		let inner_val = &self.inner.value_satoshis;
		*inner_val
	}
	/// The unique identifier to re-derive the signer for the associated channel.
	pub fn get_keys_id(&self) -> Vec<u8> {
		let inner_val = &self.inner.keys_id;
		inner_val.to_vec()
	}
	/// The necessary channel parameters that need to be provided to the signer.
	pub fn get_transaction_parameters(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters> {
		let inner_val = &self.inner.transaction_parameters;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: Clone::clone(inner_val) })
	}
}

/// A descriptor used to sign for a commitment transaction's HTLC output.
#[derive(uniffi::Object)]
pub struct HTLCDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::HTLCDescriptor,
}
#[uniffi::export]
impl HTLCDescriptor {
	/// Constructs a new HTLCDescriptor given each field
	#[uniffi::constructor]
	pub fn new(channel_derivation_parameters_arg: std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters>, commitment_txid_arg: bitcoin::hash_types::Txid, per_commitment_number_arg: u64, per_commitment_point_arg: bitcoin::secp256k1::PublicKey, feerate_per_kw_arg: u32, htlc_arg: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>, preimage_arg: Option<lightning_types::payment::PaymentPreimage>, counterparty_sig_arg: bitcoin::secp256k1::ecdsa::Signature) -> Self {
		Self { inner: lightning::sign::HTLCDescriptor {
			channel_derivation_parameters: Clone::clone(&channel_derivation_parameters_arg.inner),
			commitment_txid: commitment_txid_arg,
			per_commitment_number: per_commitment_number_arg,
			per_commitment_point: per_commitment_point_arg,
			feerate_per_kw: feerate_per_kw_arg,
			htlc: Clone::clone(&htlc_arg.inner),
			preimage: preimage_arg.map(|inner_arg| inner_arg),
			counterparty_sig: counterparty_sig_arg,
		} }
	}
	/// Serialize the HTLCDescriptor object into a byte array which can be read by HTLCDescriptor::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a HTLCDescriptor from a byte array, created by HTLCDescriptor::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::sign::HTLCDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HTLCDescriptor { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The parameters required to derive the signer for the HTLC input.
	pub fn get_channel_derivation_parameters(&self) -> std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters> {
		let inner_val = &self.inner.channel_derivation_parameters;
		std::sync::Arc::new(crate::lightning::sign::ChannelDerivationParameters { inner: Clone::clone(inner_val) })
	}
	/// The txid of the commitment transaction in which the HTLC output lives.
	pub fn get_commitment_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_val = &self.inner.commitment_txid;
		Clone::clone(inner_val)
	}
	/// The number of the commitment transaction in which the HTLC output lives.
	pub fn get_per_commitment_number(&self) -> u64 {
		let inner_val = &self.inner.per_commitment_number;
		*inner_val
	}
	/// The key tweak corresponding to the number of the commitment transaction in which the HTLC
	/// output lives. This tweak is applied to all the basepoints for both parties in the channel to
	/// arrive at unique keys per commitment.
	///
	/// See <https://github.com/lightning/bolts/blob/master/03-transactions.md#keys> for more info.
	pub fn get_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The feerate to use on the HTLC claiming transaction. This is always `0` for HTLCs
	/// originating from a channel supporting anchor outputs, otherwise it is the channel's
	/// negotiated feerate at the time the commitment transaction was built.
	pub fn get_feerate_per_kw(&self) -> u32 {
		let inner_val = &self.inner.feerate_per_kw;
		*inner_val
	}
	/// The details of the HTLC as it appears in the commitment transaction.
	pub fn get_htlc(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment> {
		let inner_val = &self.inner.htlc;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: Clone::clone(inner_val) })
	}
	/// The preimage, if `Some`, to claim the HTLC output with. If `None`, the timeout path must be
	/// taken.
	pub fn get_preimage(&self) -> Option<lightning_types::payment::PaymentPreimage> {
		let inner_val = &self.inner.preimage;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The counterparty's signature required to spend the HTLC output.
	pub fn get_counterparty_sig(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_val = &self.inner.counterparty_sig;
		Clone::clone(inner_val)
	}
	/// Returns the outpoint of the HTLC output in the commitment transaction. This is the outpoint
	/// being spent by the HTLC input in the HTLC transaction.
	pub fn outpoint(&self) -> bitcoin::transaction::OutPoint {
		let mut ret = self.inner.outpoint();
		ret
	}
	/// Returns the UTXO to be spent by the HTLC input, which can be obtained via
	/// [`Self::unsigned_tx_input`].
	pub fn previous_utxo(&self) -> bitcoin::transaction::TxOut {
		let mut ret = self.inner.previous_utxo(&bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Returns the unsigned transaction input spending the HTLC output in the commitment
	/// transaction.
	pub fn unsigned_tx_input(&self) -> bitcoin::transaction::TxIn {
		let mut ret = self.inner.unsigned_tx_input();
		ret
	}
	/// Returns the delayed output created as a result of spending the HTLC output in the commitment
	/// transaction.
	pub fn tx_output(&self) -> bitcoin::transaction::TxOut {
		let mut ret = self.inner.tx_output(&bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Returns the witness script of the HTLC output in the commitment transaction.
	pub fn witness_script(&self) -> bitcoin::script::ScriptBuf {
		let mut ret = self.inner.witness_script(&bitcoin::secp256k1::global::SECP256K1);
		ret
	}
}

/// A trait to handle Lightning channel key material without concretizing the channel type or
/// the signature mechanism.
///
/// Several methods allow errors to be returned to support async signing. In such cases, the
/// signing operation can be replayed by calling [`ChannelManager::signer_unblocked`] once the
/// result is ready, at which point the channel operation will resume. Methods which allow for
/// async results are explicitly documented as such
///
/// [`ChannelManager::signer_unblocked`]: crate::ln::channelmanager::ChannelManager::signer_unblocked
#[uniffi::export(with_foreign)]
pub trait ChannelSigner: Send + Sync {
	/// Gets the per-commitment point for a specific commitment number
	///
	/// Note that the commitment number starts at `(1 << 48) - 1` and counts backwards.
	///
	/// This method is *not* asynchronous. This method is expected to always return `Ok`
	/// immediately after we reconnect to peers, and returning an `Err` may lead to an immediate
	/// `panic`. This method will be made asynchronous in a future release.
	fn get_per_commitment_point(&self, idx: u64) -> Result<bitcoin::secp256k1::PublicKey, crate::LdkError>;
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
	fn release_commitment_secret(&self, idx: u64) -> Result<Vec<u8>, crate::LdkError>;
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
	fn validate_holder_commitment(&self, holder_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), crate::LdkError>;
	/// Validate the counterparty's revocation.
	///
	/// This is required in order for the signer to make sure that the state has moved
	/// forward and it is safe to sign the next counterparty commitment.
	///
	/// This method is *not* asynchronous. If an `Err` is returned, the channel will be immediately
	/// closed. If you wish to make this operation asynchronous, you should instead return `Ok(())`
	/// and pause future signing operations until this validation completes.
	fn validate_counterparty_revocation(&self, idx: u64, secret: bitcoin::secp256k1::SecretKey) -> Result<(), crate::LdkError>;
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
	fn channel_keys_id(&self) -> Vec<u8>;
}

/// A holder for a (possibly foreign-language) implementation of ChannelSigner,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct ChannelSignerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn ChannelSigner>,
}
impl lightning::sign::ChannelSigner for ChannelSignerAdapter {
	fn get_per_commitment_point(&self, idx: u64, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::PublicKey, ()> {
		let mut ret = self.inner.get_per_commitment_point(idx);
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn release_commitment_secret(&self, idx: u64) -> Result<[u8; 32], ()> {
		let mut ret = self.inner.release_commitment_secret(idx);
		match ret {
			Ok(res) => Ok(TryInto::<[u8; 32]>::try_into(res).expect("trait implementations must return the correct number of bytes")),
			Err(_) => Err(()),
		}
	}
	fn validate_holder_commitment(&self, holder_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), ()> {
		let mut ret = self.inner.validate_holder_commitment(std::sync::Arc::new(crate::lightning::ln::chan_utils::HolderCommitmentTransaction { inner: Clone::clone(holder_tx) }), outbound_htlc_preimages.into_iter().map(|inner_ret| inner_ret).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn validate_counterparty_revocation(&self, idx: u64, secret: &bitcoin::secp256k1::SecretKey) -> Result<(), ()> {
		let mut ret = self.inner.validate_counterparty_revocation(idx, Clone::clone(secret));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn pubkeys(&self, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> lightning::ln::chan_utils::ChannelPublicKeys {
		let mut ret = self.inner.pubkeys();
		Clone::clone(&ret.inner)
	}
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.inner.new_funding_pubkey(splice_parent_funding_txid);
		ret
	}
	fn channel_keys_id(&self) -> [u8; 32] {
		let mut ret = self.inner.channel_keys_id();
		TryInto::<[u8; 32]>::try_into(ret).expect("trait implementations must return the correct number of bytes")
	}
}

/// Represents the secret key material used for encrypting Peer Storage.
#[derive(uniffi::Object)]
pub struct PeerStorageKey {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::PeerStorageKey,
}
#[uniffi::export]
impl PeerStorageKey {
	/// Constructs a new PeerStorageKey given each field
	#[uniffi::constructor]
	pub fn new(inner_arg: Vec<u8>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::sign::PeerStorageKey {
			inner: inner_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
		} })
	}
	/// Represents the key used to encrypt and decrypt Peer Storage.
	pub fn get_inner(&self) -> Vec<u8> {
		let inner_val = &self.inner.inner;
		inner_val.to_vec()
	}
}

/// A secret key used to authenticate message contexts in received [`BlindedMessagePath`]s.
///
/// This key ensures that a node only accepts incoming messages delivered through
/// blinded paths that it constructed itself.
///
/// [`BlindedMessagePath`]: crate::blinded_path::message::BlindedMessagePath
#[derive(uniffi::Object)]
pub struct ReceiveAuthKey {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::ReceiveAuthKey,
}
#[uniffi::export]
impl ReceiveAuthKey {
	/// Constructs a new ReceiveAuthKey given each field
	#[uniffi::constructor]
	pub fn new(a_arg: Vec<u8>) -> Result<Self, crate::LdkError> {
		Ok(Self { inner: lightning::sign::ReceiveAuthKey(
			a_arg.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?,
		) })
	}
	pub fn get_a(&self) -> Vec<u8> {
		let inner_val = &self.inner.0;
		inner_val.to_vec()
	}
}

/// Specifies the recipient of an invoice.
///
/// This indicates to [`NodeSigner::sign_invoice`] what node secret key should be used to sign
/// the invoice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Recipient {
	/// The invoice should be signed with the local node secret key.
	Node,
	/// The invoice should be signed with the phantom node secret key. This secret key must be the
	/// same for all nodes participating in the [phantom node payment].
	///
	/// [phantom node payment]: PhantomKeysManager
	PhantomNode,
}
impl Recipient {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::sign::Recipient) -> Self {
		match native {
			lightning::sign::Recipient::Node => Recipient::Node,
			lightning::sign::Recipient::PhantomNode => Recipient::PhantomNode,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Recipient are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::sign::Recipient {
		match self {
			Recipient::Node => lightning::sign::Recipient::Node,
			Recipient::PhantomNode => lightning::sign::Recipient::PhantomNode,
		}
	}
}

/// A trait that describes a source of entropy.
#[uniffi::export(with_foreign)]
pub trait EntropySource: Send + Sync {
	/// Gets a unique, cryptographically-secure, random 32-byte value. This method must return a
	/// different value each time it is called.
	fn get_secure_random_bytes(&self) -> Vec<u8>;
}

/// A holder for a (possibly foreign-language) implementation of EntropySource,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct EntropySourceAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn EntropySource>,
}
impl lightning::sign::EntropySource for EntropySourceAdapter {
	fn get_secure_random_bytes(&self) -> [u8; 32] {
		let mut ret = self.inner.get_secure_random_bytes();
		TryInto::<[u8; 32]>::try_into(ret).expect("trait implementations must return the correct number of bytes")
	}
}

/// A trait that can handle cryptographic operations at the scope level of a node.
#[uniffi::export(with_foreign)]
pub trait NodeSigner: Send + Sync {
	/// Get the [`ExpandedKey`] which provides cryptographic material for various Lightning Network operations.
	///
	/// This key set is used for:
	/// - Encrypting and decrypting inbound payment metadata
	/// - Authenticating payment hashes (both LDK-provided and user-provided)
	/// - Supporting BOLT 12 Offers functionality (key derivation and authentication)
	/// - Authenticating spontaneous payments' metadata
	///
	/// This method must return the same value each time it is called.
	///
	/// If the implementor of this trait supports [phantom node payments], then every node that is
	/// intended to be included in the phantom invoice route hints must return the same value from
	/// this method. This is because LDK avoids storing inbound payment data. Instead, this key
	/// is used to construct a payment secret which is received in the payment onion and used to
	/// reconstruct the payment preimage. Therefore, for a payment to be receivable by multiple
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn get_expanded_key(&self) -> std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey>;
	/// Defines a method to derive a 32-byte encryption key for peer storage.
	///
	/// Implementations of this method must derive a secure encryption key.
	/// The key is used to encrypt or decrypt backups of our state stored with our peers.
	///
	/// Thus, if you wish to rely on recovery using this method, you should use a key which
	/// can be re-derived from data which would be available after state loss (eg the wallet seed).
	fn get_peer_storage_key(&self) -> std::sync::Arc<crate::lightning::sign::PeerStorageKey>;
	/// Returns the [`ReceiveAuthKey`] used to authenticate incoming [`BlindedMessagePath`] contexts.
	///
	/// This key is used as additional associated data (AAD) during MAC verification of the
	/// [`MessageContext`] at the final hop of a blinded path. It ensures that only paths
	/// constructed by this node will be accepted, preventing unauthorized parties from forging
	/// valid-looking messages.
	///
	/// Implementers must ensure that this key remains secret and consistent across invocations.
	///
	/// [`BlindedMessagePath`]: crate::blinded_path::message::BlindedMessagePath
	/// [`MessageContext`]: crate::blinded_path::message::MessageContext
	fn get_receive_auth_key(&self) -> std::sync::Arc<crate::lightning::sign::ReceiveAuthKey>;
	/// Get node id based on the provided [`Recipient`].
	///
	/// This method must return the same value each time it is called with a given [`Recipient`]
	/// parameter.
	///
	/// Errors if the [`Recipient`] variant is not supported by the implementation.
	fn get_node_id(&self, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, crate::LdkError>;
	/// Gets the ECDH shared secret of our node secret and `other_key`, multiplying by `tweak` if
	/// one is provided. Note that this tweak can be applied to `other_key` instead of our node
	/// secret, though this is less efficient.
	///
	/// Note that if this fails while attempting to forward an HTLC, LDK will panic. The error
	/// should be resolved to allow LDK to resume forwarding HTLCs.
	///
	/// Errors if the [`Recipient`] variant is not supported by the implementation.
	fn ecdh(&self, recipient: crate::lightning::sign::Recipient, other_key: bitcoin::secp256k1::PublicKey, tweak: Option<bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, crate::LdkError>;
	/// Sign an invoice.
	///
	/// By parameterizing by the raw invoice bytes instead of the hash, we allow implementors of
	/// this trait to parse the invoice and make sure they're signing what they expect, rather than
	/// blindly signing the hash.
	///
	/// The `hrp_bytes` are ASCII bytes, while the `invoice_data` is base32.
	///
	/// The secret key used to sign the invoice is dependent on the [`Recipient`].
	///
	/// Errors if the [`Recipient`] variant is not supported by the implementation.
	fn sign_invoice(&self, invoice: std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice>, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, crate::LdkError>;
	/// Signs the [`TaggedHash`] of a BOLT 12 invoice.
	///
	/// Implementors may check that the `invoice` is expected rather than blindly signing the tagged
	/// hash. An `Ok` result should sign `invoice.tagged_hash().as_digest()` with the node's signing
	/// key or an ephemeral key to preserve privacy, whichever is associated with
	/// [`UnsignedBolt12Invoice::signing_pubkey`].
	///
	/// [`TaggedHash`]: crate::offers::merkle::TaggedHash
	fn sign_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::LdkError>;
	/// Sign a gossip message.
	///
	/// Note that if this fails, LDK may panic and the message will not be broadcast to the network
	/// or a possible channel counterparty. If LDK panics, the error should be resolved to allow the
	/// message to be broadcast, as otherwise it may prevent one from receiving funds over the
	/// corresponding channel.
	fn sign_gossip_message(&self, msg: crate::lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::LdkError>;
	/// Sign an arbitrary message with the node's secret key.
	///
	/// Creates a digital signature of a message given the node's secret. The message is prefixed
	/// with \"Lightning Signed Message:\" before signing. See [this description of the format](https://web.archive.org/web/20191010011846/https://twitter.com/rusty_twit/status/1182102005914800128)
	/// for more details.
	///
	/// A receiver knowing the node's id and the message can be sure that the signature was generated by the caller.
	/// An `Err` can be returned to signal that the signer is unavailable / cannot produce a valid
	/// signature.
	fn sign_message(&self, msg: Vec<u8>) -> Result<String, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of NodeSigner,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct NodeSignerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn NodeSigner>,
}
impl lightning::sign::NodeSigner for NodeSignerAdapter {
	fn get_expanded_key(&self) -> lightning::ln::inbound_payment::ExpandedKey {
		let mut ret = self.inner.get_expanded_key();
		Clone::clone(&ret.inner)
	}
	fn get_peer_storage_key(&self) -> lightning::sign::PeerStorageKey {
		let mut ret = self.inner.get_peer_storage_key();
		Clone::clone(&ret.inner)
	}
	fn get_receive_auth_key(&self) -> lightning::sign::ReceiveAuthKey {
		let mut ret = self.inner.get_receive_auth_key();
		Clone::clone(&ret.inner)
	}
	fn get_node_id(&self, recipient: lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, ()> {
		let mut ret = self.inner.get_node_id(crate::lightning::sign::Recipient::from_native(&recipient));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn ecdh(&self, recipient: lightning::sign::Recipient, other_key: &bitcoin::secp256k1::PublicKey, tweak: Option<&bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, ()> {
		let mut ret = self.inner.ecdh(crate::lightning::sign::Recipient::from_native(&recipient), Clone::clone(other_key), tweak.map(|inner_val| Clone::clone(inner_val)));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn sign_invoice(&self, invoice: &lightning_invoice::RawBolt11Invoice, recipient: lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, ()> {
		let mut ret = self.inner.sign_invoice(std::sync::Arc::new(crate::lightning_invoice::RawBolt11Invoice { inner: Clone::clone(invoice) }), crate::lightning::sign::Recipient::from_native(&recipient));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn sign_bolt12_invoice(&self, invoice: &lightning::offers::invoice::UnsignedBolt12Invoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = self.inner.sign_bolt12_invoice(std::sync::Arc::new(crate::lightning::offers::invoice::UnsignedBolt12Invoice { inner: Clone::clone(invoice) }));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn sign_gossip_message(&self, msg: lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.inner.sign_gossip_message(crate::lightning::ln::msgs::UnsignedGossipMessage::from_native(&msg));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn sign_message(&self, msg: &[u8]) -> Result<String, ()> {
		let mut ret = self.inner.sign_message(msg.iter().map(|inner_val| *inner_val).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
}

/// A trait that describes a wallet capable of creating a spending [`Transaction`] from a set of
/// [`SpendableOutputDescriptor`]s.
#[uniffi::export(with_foreign)]
pub trait OutputSpender: Send + Sync {
	/// Creates a [`Transaction`] which spends the given descriptors to the given outputs, plus an
	/// output to the given change destination (if sufficient change value remains). The
	/// transaction will have a feerate, at least, of the given value.
	///
	/// The `locktime` argument is used to set the transaction's locktime. If `None`, the
	/// transaction will have a locktime of 0. It it recommended to set this to the current block
	/// height to avoid fee sniping, unless you have some specific reason to use a different
	/// locktime.
	///
	/// Returns `Err(())` if the output value is greater than the input value minus required fee,
	/// if a descriptor was duplicated, or if an output descriptor `script_pubkey`
	/// does not match the one we can spend.
	fn spend_spendable_outputs(&self, descriptors: Vec<crate::lightning::sign::SpendableOutputDescriptor>, outputs: Vec<bitcoin::transaction::TxOut>, change_destination_script: bitcoin::script::ScriptBuf, feerate_sat_per_1000_weight: u32, locktime: Option<bitcoin::locktime::absolute::LockTime>) -> Result<bitcoin::transaction::Transaction, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of OutputSpender,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct OutputSpenderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn OutputSpender>,
}
impl lightning::sign::OutputSpender for OutputSpenderAdapter {
	fn spend_spendable_outputs(&self, descriptors: &[&lightning::sign::SpendableOutputDescriptor], outputs: Vec<bitcoin::transaction::TxOut>, change_destination_script: bitcoin::script::ScriptBuf, feerate_sat_per_1000_weight: u32, locktime: Option<bitcoin::locktime::absolute::LockTime>, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::transaction::Transaction, ()> {
		let mut ret = self.inner.spend_spendable_outputs(descriptors.iter().map(|inner_val| crate::lightning::sign::SpendableOutputDescriptor::from_native((*inner_val))).collect(), outputs.into_iter().map(|inner_ret| inner_ret).collect(), change_destination_script, feerate_sat_per_1000_weight, locktime.map(|inner_ret| inner_ret));
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
}

/// A trait that can return signer instances for individual channels.
#[uniffi::export(with_foreign)]
pub trait SignerProvider: Send + Sync {
	/// Generates a unique `channel_keys_id` that can be used to obtain a [`Self::EcdsaSigner`] through
	/// [`SignerProvider::derive_channel_signer`]. The `user_channel_id` is provided to allow
	/// implementations of [`SignerProvider`] to maintain a mapping between itself and the generated
	/// `channel_keys_id`.
	///
	/// This method must return a different value each time it is called.
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> Vec<u8>;
	/// Derives the private key material backing a `Signer`.
	///
	/// To derive a new `Signer`, a fresh `channel_keys_id` should be obtained through
	/// [`SignerProvider::generate_channel_keys_id`]. Otherwise, an existing `Signer` can be
	/// re-derived from its `channel_keys_id`, which can be obtained through its trait method
	/// [`ChannelSigner::channel_keys_id`].
	fn derive_channel_signer(&self, channel_keys_id: Vec<u8>) -> std::sync::Arc<crate::lightning::sign::InMemorySigner>;
	/// Get a script pubkey which we send funds to when claiming on-chain contestable outputs.
	///
	/// If this function returns an error, this will result in a channel failing to open.
	///
	/// This method should return a different value each time it is called, to avoid linking
	/// on-chain funds across channels as controlled to the same user. `channel_keys_id` may be
	/// used to derive a unique value for each channel.
	fn get_destination_script(&self, channel_keys_id: Vec<u8>) -> Result<bitcoin::script::ScriptBuf, crate::LdkError>;
	/// Get a script pubkey which we will send funds to when closing a channel.
	///
	/// If this function returns an error, this will result in a channel failing to open or close.
	/// In the event of a failure when the counterparty is initiating a close, this can result in a
	/// channel force close.
	///
	/// This method should return a different value each time it is called, to avoid linking
	/// on-chain funds across channels as controlled to the same user.
	fn get_shutdown_scriptpubkey(&self) -> Result<std::sync::Arc<crate::lightning::ln::script::ShutdownScript>, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of SignerProvider,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct SignerProviderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SignerProvider>,
}
impl lightning::sign::SignerProvider for SignerProviderAdapter {
	type EcdsaSigner = lightning::sign::InMemorySigner;
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> [u8; 32] {
		let mut ret = self.inner.generate_channel_keys_id(inbound, user_channel_id);
		TryInto::<[u8; 32]>::try_into(ret).expect("trait implementations must return the correct number of bytes")
	}
	fn derive_channel_signer(&self, channel_keys_id: [u8; 32]) -> lightning::sign::InMemorySigner {
		let mut ret = self.inner.derive_channel_signer(channel_keys_id.to_vec());
		Clone::clone(&ret.inner)
	}
	fn get_destination_script(&self, channel_keys_id: [u8; 32]) -> Result<bitcoin::script::ScriptBuf, ()> {
		let mut ret = self.inner.get_destination_script(channel_keys_id.to_vec());
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn get_shutdown_scriptpubkey(&self) -> Result<lightning::ln::script::ShutdownScript, ()> {
		let mut ret = self.inner.get_shutdown_scriptpubkey();
		match ret {
			Ok(res) => Ok(Clone::clone(&res.inner)),
			Err(_) => Err(()),
		}
	}
}

/// A synchronous helper trait that describes an on-chain wallet capable of returning a (change) destination script.
#[uniffi::export(with_foreign)]
pub trait ChangeDestinationSourceSync: Send + Sync {
	/// Returns a script pubkey which can be used as a change destination for
	/// [`OutputSpender::spend_spendable_outputs`].
	///
	/// This method should return a different value each time it is called, to avoid linking
	/// on-chain funds controlled to the same user.
	fn get_change_destination_script(&self) -> Result<bitcoin::script::ScriptBuf, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of ChangeDestinationSourceSync,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct ChangeDestinationSourceSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn ChangeDestinationSourceSync>,
}
impl lightning::sign::ChangeDestinationSourceSync for ChangeDestinationSourceSyncAdapter {
	fn get_change_destination_script(&self) -> Result<bitcoin::script::ScriptBuf, ()> {
		let mut ret = self.inner.get_change_destination_script();
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
}

/// A wrapper around [`ChangeDestinationSource`] to allow for async calls.
///
/// You should likely never use this directly but rather allow LDK to build this when required to
/// build higher-level sync wrappers.
#[derive(uniffi::Object)]
pub struct ChangeDestinationSourceSyncWrapper {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::sign::ChangeDestinationSourceSyncWrapper<std::sync::Arc<crate::lightning::sign::ChangeDestinationSourceSyncAdapter>>>,
}
#[uniffi::export]
impl ChangeDestinationSourceSyncWrapper {
	/// Creates a new [`ChangeDestinationSourceSyncWrapper`].
	#[uniffi::constructor]
	pub fn new(source: std::sync::Arc<dyn crate::lightning::sign::ChangeDestinationSourceSync>) -> Self {
		let mut ret = <lightning::sign::ChangeDestinationSourceSyncWrapper<std::sync::Arc<crate::lightning::sign::ChangeDestinationSourceSyncAdapter>>>::new(std::sync::Arc::new(crate::lightning::sign::ChangeDestinationSourceSyncAdapter { inner: source }));
		Self { inner: std::sync::Arc::new(ret) }
	}
}

/// Computes the tweak to apply to the base funding key of a channel.
///
/// The tweak is computed similar to existing tweaks used in
/// [BOLT-3](https://github.com/lightning/bolts/blob/master/03-transactions.md#key-derivation):
///
/// 1. We use the txid of the funding transaction the splice transaction is spending instead of the
///    `per_commitment_point` to guarantee uniqueness.
/// 2. We include the private key instead of the public key to guarantee only those with knowledge
///    of it can re-derive the new funding key.
///
///   tweak = SHA256(splice_parent_funding_txid || base_funding_secret_key)
///   tweaked_funding_key = base_funding_key + tweak
///
/// While the use of this tweak is not required (signers may choose to compute a tweak of their
/// choice), signers must ensure their tweak guarantees the two properties mentioned above:
/// uniqueness and derivable only by one or both of the channel participants.
#[uniffi::export]
pub fn compute_funding_key_tweak(base_funding_secret_key: bitcoin::secp256k1::SecretKey, splice_parent_funding_txid: bitcoin::hash_types::Txid) -> bitcoin::secp256k1::Scalar {
	let mut ret = lightning::sign::compute_funding_key_tweak(&base_funding_secret_key, &splice_parent_funding_txid);
	ret
}

/// A simple implementation of [`EcdsaChannelSigner`] that just keeps the private keys in memory.
///
/// This implementation performs no policy checks and is insufficient by itself as
/// a secure external signer.
#[derive(uniffi::Object)]
pub struct InMemorySigner {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::InMemorySigner,
}
#[uniffi::export]
impl InMemorySigner {
	/// Holder secret key for blinded revocation pubkey.
	pub fn get_revocation_base_key(&self) -> bitcoin::secp256k1::SecretKey {
		let inner_val = &self.inner.revocation_base_key;
		Clone::clone(inner_val)
	}
	/// Holder secret key used in an HTLC transaction.
	pub fn get_delayed_payment_base_key(&self) -> bitcoin::secp256k1::SecretKey {
		let inner_val = &self.inner.delayed_payment_base_key;
		Clone::clone(inner_val)
	}
	/// Holder HTLC secret key used in commitment transaction HTLC outputs.
	pub fn get_htlc_base_key(&self) -> bitcoin::secp256k1::SecretKey {
		let inner_val = &self.inner.htlc_base_key;
		Clone::clone(inner_val)
	}
	/// Commitment seed.
	pub fn get_commitment_seed(&self) -> Vec<u8> {
		let inner_val = &self.inner.commitment_seed;
		inner_val.to_vec()
	}
	/// Holder secret key in the 2-of-2 multisig script of a channel. This key also backs the
	/// holder's anchor output in a commitment transaction, if one is present.
	pub fn funding_key(&self, splice_parent_funding_txid: Option<bitcoin::hash_types::Txid>) -> bitcoin::secp256k1::SecretKey {
		let mut ret = self.inner.funding_key(splice_parent_funding_txid.map(|inner_arg| inner_arg));
		ret
	}
}

/// InMemorySigner can be used directly anywhere an implementation of EntropySource is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl EntropySource for InMemorySigner {
	fn get_secure_random_bytes(&self) -> Vec<u8> {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&self.inner);
		ret.to_vec()
	}
}

/// InMemorySigner can be used directly anywhere an implementation of ChannelSigner is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl ChannelSigner for InMemorySigner {
	fn get_per_commitment_point(&self, idx: u64) -> Result<bitcoin::secp256k1::PublicKey, crate::LdkError> {
		let mut ret = lightning::sign::ChannelSigner::get_per_commitment_point(&self.inner, idx, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn release_commitment_secret(&self, idx: u64) -> Result<Vec<u8>, crate::LdkError> {
		let mut ret = lightning::sign::ChannelSigner::release_commitment_secret(&self.inner, idx);
		match ret {
			Ok(res) => Ok(res.to_vec()),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn validate_holder_commitment(&self, holder_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), crate::LdkError> {
		let mut ret = lightning::sign::ChannelSigner::validate_holder_commitment(&self.inner, &holder_tx.inner, outbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn validate_counterparty_revocation(&self, idx: u64, secret: bitcoin::secp256k1::SecretKey) -> Result<(), crate::LdkError> {
		let mut ret = lightning::sign::ChannelSigner::validate_counterparty_revocation(&self.inner, idx, &secret);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let mut ret = lightning::sign::ChannelSigner::pubkeys(&self.inner, &bitcoin::secp256k1::global::SECP256K1);
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: ret })
	}
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid) -> bitcoin::secp256k1::PublicKey {
		let mut ret = lightning::sign::ChannelSigner::new_funding_pubkey(&self.inner, splice_parent_funding_txid, &bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	fn channel_keys_id(&self) -> Vec<u8> {
		let mut ret = lightning::sign::ChannelSigner::channel_keys_id(&self.inner);
		ret.to_vec()
	}
}

/// Simple implementation of [`EntropySource`], [`NodeSigner`], and [`SignerProvider`] that takes a
/// 32-byte seed for use as a BIP 32 extended key and derives keys from that.
///
/// Your `node_id` is seed/0'.
/// Unilateral closes may use seed/1'.
/// Cooperative closes may use seed/2'.
/// The two close keys may be needed to claim on-chain funds!
///
/// This struct cannot be used for nodes that wish to support receiving phantom payments;
/// [`PhantomKeysManager`] must be used instead.
///
/// Note that switching between this struct and [`PhantomKeysManager`] will invalidate any
/// previously issued invoices and attempts to pay previous invoices will fail.
#[derive(uniffi::Object)]
pub struct KeysManager {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::KeysManager,
}
#[uniffi::export]
impl KeysManager {
	/// Constructs a [`KeysManager`] from a 32-byte seed. If the seed is in some way biased (e.g.,
	/// your CSRNG is busted) this may panic (but more importantly, you will possibly lose funds).
	/// `starting_time` isn't strictly required to actually be a time, but it must absolutely,
	/// without a doubt, be unique to this instance. ie if you start multiple times with the same
	/// `seed`, `starting_time` must be unique to each run. Thus, the easiest way to achieve this
	/// is to simply use the current time (with very high precision).
	///
	/// The `seed` MUST be backed up safely prior to use so that the keys can be re-created, however,
	/// obviously, `starting_time` should be unique every time you reload the library - it is only
	/// used to generate new ephemeral key data (which will be stored by the individual channel if
	/// necessary).
	///
	/// Note that the seed is required to recover certain on-chain funds independent of
	/// [`ChannelMonitor`] data, though a current copy of [`ChannelMonitor`] data is also required
	/// for any channel, and some on-chain during-closing funds.
	///
	/// If `v2_remote_key_derivation` is set, the `script_pubkey`s which receive funds on-chain when
	/// our counterparty force-closes will be one of a static set of [`STATIC_PAYMENT_KEY_COUNT`]*2
	/// possible `script_pubkey`s. This only applies to new or spliced channels, however if this is
	/// set you *MUST NOT* downgrade to a version of LDK prior to 0.2.
	///
	///
	/// (documentation truncated - see the rust-lightning documentation)
	#[uniffi::constructor]
	pub fn new(seed: Vec<u8>, starting_time_secs: u64, starting_time_nanos: u32, v2_remote_key_derivation: bool) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::sign::KeysManager>::new(&(seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), starting_time_secs, starting_time_nanos, v2_remote_key_derivation);
		Ok(Self { inner: ret })
	}
	/// Gets the \"node_id\" secret key used to sign gossip announcements, decode onion data, etc.
	pub fn get_node_secret_key(&self) -> bitcoin::secp256k1::SecretKey {
		let mut ret = self.inner.get_node_secret_key();
		ret
	}
	/// Gets the set of possible `script_pubkey`s which can appear on chain for our
	/// non-HTLC-encumbered balance if our counterparty force-closes a channel.
	///
	/// If you've lost all data except your seed, asking your peers nicely to force-close the
	/// chanels they had with you (and hoping they don't broadcast a stale state and that there are
	/// no pending HTLCs in the latest state) and scanning the chain for these `script_pubkey`s can
	/// allow you to recover (some of) your funds.
	///
	/// Only channels opened when using a [`KeysManager`] with the `v2_remote_key_derivation`
	/// argument to [`KeysManager::new`] set, or any spliced channels will close to such scripts,
	/// other channels will close to a randomly-generated `script_pubkey`.
	pub fn possible_v2_counterparty_closed_balance_spks(&self) -> Vec<bitcoin::script::ScriptBuf> {
		let mut ret = self.inner.possible_v2_counterparty_closed_balance_spks(&bitcoin::secp256k1::global::SECP256K1);
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Derive an old [`EcdsaChannelSigner`] containing per-channel secrets based on a key derivation parameters.
	pub fn derive_channel_keys(&self, params: Vec<u8>) -> Result<std::sync::Arc<crate::lightning::sign::InMemorySigner>, crate::LdkError> {
		let mut ret = self.inner.derive_channel_keys(&(params.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?));
		Ok(std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: ret }))
	}
}

/// KeysManager can be used directly anywhere an implementation of EntropySource is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl EntropySource for KeysManager {
	fn get_secure_random_bytes(&self) -> Vec<u8> {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&self.inner);
		ret.to_vec()
	}
}

/// KeysManager can be used directly anywhere an implementation of NodeSigner is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl NodeSigner for KeysManager {
	fn get_expanded_key(&self) -> std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey> {
		let mut ret = lightning::sign::NodeSigner::get_expanded_key(&self.inner);
		std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: ret })
	}
	fn get_peer_storage_key(&self) -> std::sync::Arc<crate::lightning::sign::PeerStorageKey> {
		let mut ret = lightning::sign::NodeSigner::get_peer_storage_key(&self.inner);
		std::sync::Arc::new(crate::lightning::sign::PeerStorageKey { inner: ret })
	}
	fn get_receive_auth_key(&self) -> std::sync::Arc<crate::lightning::sign::ReceiveAuthKey> {
		let mut ret = lightning::sign::NodeSigner::get_receive_auth_key(&self.inner);
		std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: ret })
	}
	fn get_node_id(&self, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::get_node_id(&self.inner, recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn ecdh(&self, recipient: crate::lightning::sign::Recipient, other_key: bitcoin::secp256k1::PublicKey, tweak: Option<bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::ecdh(&self.inner, recipient.into_native(), &other_key, tweak.as_ref());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_invoice(&self, invoice: std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice>, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_invoice(&self.inner, &invoice.inner, recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_bolt12_invoice(&self.inner, &invoice.inner);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_gossip_message(&self, msg: crate::lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_gossip_message(&self.inner, msg.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_message(&self, msg: Vec<u8>) -> Result<String, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_message(&self.inner, &msg.into_iter().map(|inner_arg| inner_arg).collect::<Vec<_>>()[..]);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// KeysManager can be used directly anywhere an implementation of SignerProvider is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl SignerProvider for KeysManager {
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> Vec<u8> {
		let mut ret = lightning::sign::SignerProvider::generate_channel_keys_id(&self.inner, inbound, user_channel_id);
		ret.to_vec()
	}
	fn derive_channel_signer(&self, channel_keys_id: Vec<u8>) -> std::sync::Arc<crate::lightning::sign::InMemorySigner> {
		let mut ret = lightning::sign::SignerProvider::derive_channel_signer(&self.inner, TryInto::<[u8; 32]>::try_into(channel_keys_id).expect("trait implementations must return the correct number of bytes"));
		std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: ret })
	}
	fn get_destination_script(&self, channel_keys_id: Vec<u8>) -> Result<bitcoin::script::ScriptBuf, crate::LdkError> {
		let mut ret = lightning::sign::SignerProvider::get_destination_script(&self.inner, TryInto::<[u8; 32]>::try_into(channel_keys_id).expect("trait implementations must return the correct number of bytes"));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn get_shutdown_scriptpubkey(&self) -> Result<std::sync::Arc<crate::lightning::ln::script::ShutdownScript>, crate::LdkError> {
		let mut ret = lightning::sign::SignerProvider::get_shutdown_scriptpubkey(&self.inner);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::script::ShutdownScript { inner: res })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// Similar to [`KeysManager`], but allows the node using this struct to receive phantom node
/// payments.
///
/// A phantom node payment is a payment made to a phantom invoice, which is an invoice that can be
/// paid to one of multiple nodes. This works because we encode the invoice route hints such that
/// LDK will recognize an incoming payment as destined for a phantom node, and collect the payment
/// itself without ever needing to forward to this fake node.
///
/// Phantom node payments are useful for load balancing between multiple LDK nodes. They also
/// provide some fault tolerance, because payers will automatically retry paying other provided
/// nodes in the case that one node goes down.
///
/// Note that multi-path payments are not supported in phantom invoices for security reasons.
/// Switching between this struct and [`KeysManager`] will invalidate any previously issued
/// invoices and attempts to pay previous invoices will fail.
#[derive(uniffi::Object)]
pub struct PhantomKeysManager {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::PhantomKeysManager,
}
#[uniffi::export]
impl PhantomKeysManager {
	/// Constructs a [`PhantomKeysManager`] given a 32-byte seed and an additional `cross_node_seed`
	/// that is shared across all nodes that intend to participate in [phantom node payments]
	/// together.
	///
	/// See [`KeysManager::new`] for more information on `seed`, `starting_time_secs`,
	/// `starting_time_nanos`, and `v2_remote_key_derivation`.
	///
	/// `cross_node_seed` must be the same across all phantom payment-receiving nodes and also the
	/// same across restarts, or else inbound payments may fail.
	///
	/// [phantom node payments]: PhantomKeysManager
	#[uniffi::constructor]
	pub fn new(seed: Vec<u8>, starting_time_secs: u64, starting_time_nanos: u32, cross_node_seed: Vec<u8>, v2_remote_key_derivation: bool) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::sign::PhantomKeysManager>::new(&(seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), starting_time_secs, starting_time_nanos, &(cross_node_seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), v2_remote_key_derivation);
		Ok(Self { inner: ret })
	}
	/// See [`KeysManager::derive_channel_keys`] for documentation on this method.
	pub fn derive_channel_keys(&self, params: Vec<u8>) -> Result<std::sync::Arc<crate::lightning::sign::InMemorySigner>, crate::LdkError> {
		let mut ret = self.inner.derive_channel_keys(&(params.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?));
		Ok(std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: ret }))
	}
	/// Gets the \"node_id\" secret key used to sign gossip announcements, decode onion data, etc.
	pub fn get_node_secret_key(&self) -> bitcoin::secp256k1::SecretKey {
		let mut ret = self.inner.get_node_secret_key();
		ret
	}
	/// Gets the \"node_id\" secret key of the phantom node used to sign invoices, decode the
	/// last-hop onion data, etc.
	pub fn get_phantom_node_secret_key(&self) -> bitcoin::secp256k1::SecretKey {
		let mut ret = self.inner.get_phantom_node_secret_key();
		ret
	}
}

/// PhantomKeysManager can be used directly anywhere an implementation of EntropySource is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl EntropySource for PhantomKeysManager {
	fn get_secure_random_bytes(&self) -> Vec<u8> {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&self.inner);
		ret.to_vec()
	}
}

/// PhantomKeysManager can be used directly anywhere an implementation of NodeSigner is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl NodeSigner for PhantomKeysManager {
	fn get_expanded_key(&self) -> std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey> {
		let mut ret = lightning::sign::NodeSigner::get_expanded_key(&self.inner);
		std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: ret })
	}
	fn get_peer_storage_key(&self) -> std::sync::Arc<crate::lightning::sign::PeerStorageKey> {
		let mut ret = lightning::sign::NodeSigner::get_peer_storage_key(&self.inner);
		std::sync::Arc::new(crate::lightning::sign::PeerStorageKey { inner: ret })
	}
	fn get_receive_auth_key(&self) -> std::sync::Arc<crate::lightning::sign::ReceiveAuthKey> {
		let mut ret = lightning::sign::NodeSigner::get_receive_auth_key(&self.inner);
		std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: ret })
	}
	fn get_node_id(&self, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::get_node_id(&self.inner, recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn ecdh(&self, recipient: crate::lightning::sign::Recipient, other_key: bitcoin::secp256k1::PublicKey, tweak: Option<bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::ecdh(&self.inner, recipient.into_native(), &other_key, tweak.as_ref());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_invoice(&self, invoice: std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice>, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_invoice(&self.inner, &invoice.inner, recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_bolt12_invoice(&self.inner, &invoice.inner);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_gossip_message(&self, msg: crate::lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_gossip_message(&self.inner, msg.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_message(&self, msg: Vec<u8>) -> Result<String, crate::LdkError> {
		let mut ret = lightning::sign::NodeSigner::sign_message(&self.inner, &msg.into_iter().map(|inner_arg| inner_arg).collect::<Vec<_>>()[..]);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// PhantomKeysManager can be used directly anywhere an implementation of SignerProvider is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl SignerProvider for PhantomKeysManager {
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> Vec<u8> {
		let mut ret = lightning::sign::SignerProvider::generate_channel_keys_id(&self.inner, inbound, user_channel_id);
		ret.to_vec()
	}
	fn derive_channel_signer(&self, channel_keys_id: Vec<u8>) -> std::sync::Arc<crate::lightning::sign::InMemorySigner> {
		let mut ret = lightning::sign::SignerProvider::derive_channel_signer(&self.inner, TryInto::<[u8; 32]>::try_into(channel_keys_id).expect("trait implementations must return the correct number of bytes"));
		std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: ret })
	}
	fn get_destination_script(&self, channel_keys_id: Vec<u8>) -> Result<bitcoin::script::ScriptBuf, crate::LdkError> {
		let mut ret = lightning::sign::SignerProvider::get_destination_script(&self.inner, TryInto::<[u8; 32]>::try_into(channel_keys_id).expect("trait implementations must return the correct number of bytes"));
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn get_shutdown_scriptpubkey(&self) -> Result<std::sync::Arc<crate::lightning::ln::script::ShutdownScript>, crate::LdkError> {
		let mut ret = lightning::sign::SignerProvider::get_shutdown_scriptpubkey(&self.inner);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::script::ShutdownScript { inner: res })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// An implementation of [`EntropySource`] using ChaCha20.
#[derive(uniffi::Object)]
pub struct RandomBytes {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::RandomBytes,
}
#[uniffi::export]
impl RandomBytes {
	/// Creates a new instance using the given seed.
	#[uniffi::constructor]
	pub fn new(seed: Vec<u8>) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::sign::RandomBytes>::new(seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?);
		Ok(Self { inner: ret })
	}
}

/// RandomBytes can be used directly anywhere an implementation of EntropySource is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl EntropySource for RandomBytes {
	fn get_secure_random_bytes(&self) -> Vec<u8> {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&self.inner);
		ret.to_vec()
	}
}
