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
#[derive(uniffi::Object)]
pub struct SpendableOutputDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: lightning::sign::SpendableOutputDescriptor,
}
#[uniffi::export]
impl SpendableOutputDescriptor {
	/// Serialize the SpendableOutputDescriptor object into a byte array which can be read by SpendableOutputDescriptor::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a SpendableOutputDescriptor from a byte array, created by SpendableOutputDescriptor::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::sign::SpendableOutputDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(SpendableOutputDescriptor { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Returns the outpoint of the spendable output.
	pub fn spendable_outpoint(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let mut ret = self.inner.spendable_outpoint();
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: ret })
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
	/// [`ChannelMonitor`]: crate::chain::channelmonitor::ChannelMonitor
	#[uniffi::constructor]
	pub fn new(seed: Vec<u8>, starting_time_secs: u64, starting_time_nanos: u32, v2_remote_key_derivation: bool) -> Result<Self, crate::LdkError> {
		let mut ret = lightning::sign::KeysManager::new(&(seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), starting_time_secs, starting_time_nanos, v2_remote_key_derivation);
		Ok(Self { inner: ret })
	}
	/// Gets the \"node_id\" secret key used to sign gossip announcements, decode onion data, etc.
	pub fn get_node_secret_key(&self) -> bitcoin::secp256k1::SecretKey {
		let mut ret = self.inner.get_node_secret_key();
		ret
	}
	/// Derive an old [`EcdsaChannelSigner`] containing per-channel secrets based on a key derivation parameters.
	pub fn derive_channel_keys(&self, params: Vec<u8>) -> Result<std::sync::Arc<crate::lightning::sign::InMemorySigner>, crate::LdkError> {
		let mut ret = self.inner.derive_channel_keys(&(params.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?));
		Ok(std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: ret }))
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
		let mut ret = lightning::sign::PhantomKeysManager::new(&(seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), starting_time_secs, starting_time_nanos, &(cross_node_seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?), v2_remote_key_derivation);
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
		let mut ret = lightning::sign::RandomBytes::new(seed.try_into().map_err(|_| crate::LdkError::Decode { msg: "byte array of invalid length".to_owned() })?);
		Ok(Self { inner: ret })
	}
}
