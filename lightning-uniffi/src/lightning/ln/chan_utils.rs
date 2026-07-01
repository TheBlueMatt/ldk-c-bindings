// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Various utilities for building scripts related to channels. These are
//! largely of interest for those implementing the traits on [`crate::sign`] by hand.

/// Describes the type of HTLC claim as determined by analyzing the witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum HTLCClaim {
	/// Claims an offered output on a commitment transaction through the timeout path.
	OfferedTimeout,
	/// Claims an offered output on a commitment transaction through the success path.
	OfferedPreimage,
	/// Claims an accepted output on a commitment transaction through the timeout path.
	AcceptedTimeout,
	/// Claims an accepted output on a commitment transaction through the success path.
	AcceptedPreimage,
	/// Claims an offered/accepted output on a commitment transaction through the revocation path.
	Revocation,
}
impl HTLCClaim {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::chan_utils::HTLCClaim) -> Self {
		match native {
			lightning::ln::chan_utils::HTLCClaim::OfferedTimeout => HTLCClaim::OfferedTimeout,
			lightning::ln::chan_utils::HTLCClaim::OfferedPreimage => HTLCClaim::OfferedPreimage,
			lightning::ln::chan_utils::HTLCClaim::AcceptedTimeout => HTLCClaim::AcceptedTimeout,
			lightning::ln::chan_utils::HTLCClaim::AcceptedPreimage => HTLCClaim::AcceptedPreimage,
			lightning::ln::chan_utils::HTLCClaim::Revocation => HTLCClaim::Revocation,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of HTLCClaim are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::ln::chan_utils::HTLCClaim {
		match self {
			HTLCClaim::OfferedTimeout => lightning::ln::chan_utils::HTLCClaim::OfferedTimeout,
			HTLCClaim::OfferedPreimage => lightning::ln::chan_utils::HTLCClaim::OfferedPreimage,
			HTLCClaim::AcceptedTimeout => lightning::ln::chan_utils::HTLCClaim::AcceptedTimeout,
			HTLCClaim::AcceptedPreimage => lightning::ln::chan_utils::HTLCClaim::AcceptedPreimage,
			HTLCClaim::Revocation => lightning::ln::chan_utils::HTLCClaim::Revocation,
		}
	}
}

/// Implements the per-commitment secret storage scheme from
/// [BOLT 3](https://github.com/lightning/bolts/blob/dcbf8583976df087c79c3ce0b535311212e6812d/03-transactions.md#efficient-per-commitment-secret-storage).
///
/// Allows us to keep track of all of the revocation secrets of our counterparty in just 50*32 bytes
/// or so.
#[derive(uniffi::Object)]
pub struct CounterpartyCommitmentSecrets {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::CounterpartyCommitmentSecrets,
}
#[uniffi::export]
impl CounterpartyCommitmentSecrets {
	/// Serialize the CounterpartyCommitmentSecrets object into a byte array which can be read by CounterpartyCommitmentSecrets::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a CounterpartyCommitmentSecrets from a byte array, created by CounterpartyCommitmentSecrets::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::CounterpartyCommitmentSecrets as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(CounterpartyCommitmentSecrets { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// The set of public keys which are used in the creation of one commitment transaction.
/// These are derived from the channel base keys and per-commitment data.
///
/// A broadcaster key is provided from potential broadcaster of the computed transaction.
/// A countersignatory key is coming from a protocol participant unable to broadcast the
/// transaction.
///
/// These keys are assumed to be good, either because the code derived them from
/// channel basepoints via the new function, or they were obtained via
/// CommitmentTransaction.trust().keys() because we trusted the source of the
/// pre-calculated keys.
#[derive(uniffi::Object)]
pub struct TxCreationKeys {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::TxCreationKeys,
}
#[uniffi::export]
impl TxCreationKeys {
	/// Constructs a new TxCreationKeys given each field
	#[uniffi::constructor]
	pub fn new(per_commitment_point_arg: bitcoin::secp256k1::PublicKey, revocation_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>, broadcaster_htlc_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey>, countersignatory_htlc_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey>, broadcaster_delayed_payment_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentKey>) -> Self {
		Self { inner: lightning::ln::chan_utils::TxCreationKeys {
			per_commitment_point: per_commitment_point_arg,
			revocation_key: Clone::clone(&revocation_key_arg.inner),
			broadcaster_htlc_key: Clone::clone(&broadcaster_htlc_key_arg.inner),
			countersignatory_htlc_key: Clone::clone(&countersignatory_htlc_key_arg.inner),
			broadcaster_delayed_payment_key: Clone::clone(&broadcaster_delayed_payment_key_arg.inner),
		} }
	}
	/// Serialize the TxCreationKeys object into a byte array which can be read by TxCreationKeys::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a TxCreationKeys from a byte array, created by TxCreationKeys::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::TxCreationKeys as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(TxCreationKeys { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The broadcaster's per-commitment public key which was used to derive the other keys.
	pub fn get_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The revocation key which is used to allow the broadcaster of the commitment
	/// transaction to provide their counterparty the ability to punish them if they broadcast
	/// an old state.
	pub fn get_revocation_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey> {
		let inner_val = &self.inner.revocation_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::RevocationKey { inner: Clone::clone(inner_val) })
	}
	/// Broadcaster's HTLC Key
	pub fn get_broadcaster_htlc_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey> {
		let inner_val = &self.inner.broadcaster_htlc_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::HtlcKey { inner: Clone::clone(inner_val) })
	}
	/// Countersignatory's HTLC Key
	pub fn get_countersignatory_htlc_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey> {
		let inner_val = &self.inner.countersignatory_htlc_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::HtlcKey { inner: Clone::clone(inner_val) })
	}
	/// Broadcaster's Payment Key (which isn't allowed to be spent from for some delay)
	pub fn get_broadcaster_delayed_payment_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentKey> {
		let inner_val = &self.inner.broadcaster_delayed_payment_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::DelayedPaymentKey { inner: Clone::clone(inner_val) })
	}
}

/// One counterparty's public keys which do not change over the life of a channel.
#[derive(uniffi::Object)]
pub struct ChannelPublicKeys {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::ChannelPublicKeys,
}
#[uniffi::export]
impl ChannelPublicKeys {
	/// Constructs a new ChannelPublicKeys given each field
	#[uniffi::constructor]
	pub fn new(funding_pubkey_arg: bitcoin::secp256k1::PublicKey, revocation_basepoint_arg: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, payment_point_arg: bitcoin::secp256k1::PublicKey, delayed_payment_basepoint_arg: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentBasepoint>, htlc_basepoint_arg: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint>) -> Self {
		Self { inner: lightning::ln::chan_utils::ChannelPublicKeys {
			funding_pubkey: funding_pubkey_arg,
			revocation_basepoint: Clone::clone(&revocation_basepoint_arg.inner),
			payment_point: payment_point_arg,
			delayed_payment_basepoint: Clone::clone(&delayed_payment_basepoint_arg.inner),
			htlc_basepoint: Clone::clone(&htlc_basepoint_arg.inner),
		} }
	}
	/// Serialize the ChannelPublicKeys object into a byte array which can be read by ChannelPublicKeys::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a ChannelPublicKeys from a byte array, created by ChannelPublicKeys::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::ChannelPublicKeys as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(ChannelPublicKeys { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The public key which is used to sign all commitment transactions, as it appears in the
	/// on-chain channel lock-in 2-of-2 multisig output.
	pub fn get_funding_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.funding_pubkey;
		Clone::clone(inner_val)
	}
	/// The base point which is used (with [`RevocationKey::from_basepoint`]) to derive per-commitment
	/// revocation keys. This is combined with the per-commitment-secret generated by the
	/// counterparty to create a secret which the counterparty can reveal to revoke previous
	/// states.
	pub fn get_revocation_basepoint(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint> {
		let inner_val = &self.inner.revocation_basepoint;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::RevocationBasepoint { inner: Clone::clone(inner_val) })
	}
	/// The public key on which the non-broadcaster (ie the countersignatory) receives an immediately
	/// spendable primary channel balance on the broadcaster's commitment transaction. This key is
	/// static across every commitment transaction.
	pub fn get_payment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_val = &self.inner.payment_point;
		Clone::clone(inner_val)
	}
	/// The base point which is used (with derive_public_key) to derive a per-commitment payment
	/// public key which receives non-HTLC-encumbered funds which are only available for spending
	/// after some delay (or can be claimed via the revocation path).
	pub fn get_delayed_payment_basepoint(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentBasepoint> {
		let inner_val = &self.inner.delayed_payment_basepoint;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::DelayedPaymentBasepoint { inner: Clone::clone(inner_val) })
	}
	/// The base point which is used (with derive_public_key) to derive a per-commitment public key
	/// which is used to encumber HTLC-in-flight outputs.
	pub fn get_htlc_basepoint(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint> {
		let inner_val = &self.inner.htlc_basepoint;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::HtlcBasepoint { inner: Clone::clone(inner_val) })
	}
}

/// Information about an HTLC as it appears in a commitment transaction
#[derive(uniffi::Object)]
pub struct HTLCOutputInCommitment {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::HTLCOutputInCommitment,
}
#[uniffi::export]
impl HTLCOutputInCommitment {
	/// Constructs a new HTLCOutputInCommitment given each field
	#[uniffi::constructor]
	pub fn new(offered_arg: bool, amount_msat_arg: u64, cltv_expiry_arg: u32, payment_hash_arg: lightning_types::payment::PaymentHash, transaction_output_index_arg: Option<u32>) -> Self {
		Self { inner: lightning::ln::chan_utils::HTLCOutputInCommitment {
			offered: offered_arg,
			amount_msat: amount_msat_arg,
			cltv_expiry: cltv_expiry_arg,
			payment_hash: payment_hash_arg,
			transaction_output_index: transaction_output_index_arg.map(|inner_arg| inner_arg),
		} }
	}
	/// Serialize the HTLCOutputInCommitment object into a byte array which can be read by HTLCOutputInCommitment::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a HTLCOutputInCommitment from a byte array, created by HTLCOutputInCommitment::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::HTLCOutputInCommitment as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HTLCOutputInCommitment { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Whether the HTLC was \"offered\" (ie outbound in relation to this commitment transaction).
	/// Note that this is not the same as whether it is ountbound *from us*. To determine that you
	/// need to compare this value to whether the commitment transaction in question is that of
	/// the counterparty or our own.
	pub fn get_offered(&self) -> bool {
		let inner_val = &self.inner.offered;
		*inner_val
	}
	/// The value, in msat, of the HTLC. The value as it appears in the commitment transaction is
	/// this divided by 1000.
	pub fn get_amount_msat(&self) -> u64 {
		let inner_val = &self.inner.amount_msat;
		*inner_val
	}
	/// The CLTV lock-time at which this HTLC expires.
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_val = &self.inner.cltv_expiry;
		*inner_val
	}
	/// The hash of the preimage which unlocks this HTLC.
	pub fn get_payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let inner_val = &self.inner.payment_hash;
		Clone::clone(inner_val)
	}
	/// The position within the commitment transactions' outputs. This may be None if the value is
	/// below the dust limit (in which case no output appears in the commitment transaction and the
	/// value is spent to additional transaction fees).
	pub fn get_transaction_output_index(&self) -> Option<u32> {
		let inner_val = &self.inner.transaction_output_index;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
}

/// Per-channel data used to build transactions in conjunction with the per-commitment data (CommitmentTransaction).
/// The fields are organized by holder/counterparty.
///
/// Normally, this is converted to the broadcaster/countersignatory-organized DirectedChannelTransactionParameters
/// before use, via the as_holder_broadcastable and as_counterparty_broadcastable functions.
#[derive(uniffi::Object)]
pub struct ChannelTransactionParameters {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::ChannelTransactionParameters,
}
#[uniffi::export]
impl ChannelTransactionParameters {
	/// Serialize the ChannelTransactionParameters object into a byte array which can be read by ChannelTransactionParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Holder public keys
	pub fn get_holder_pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let inner_val = &self.inner.holder_pubkeys;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: Clone::clone(inner_val) })
	}
	/// The contest delay selected by the holder, which applies to counterparty-broadcast transactions
	pub fn get_holder_selected_contest_delay(&self) -> u16 {
		let inner_val = &self.inner.holder_selected_contest_delay;
		*inner_val
	}
	/// Whether the holder is the initiator of this channel.
	/// This is an input to the commitment number obscure factor computation.
	pub fn get_is_outbound_from_holder(&self) -> bool {
		let inner_val = &self.inner.is_outbound_from_holder;
		*inner_val
	}
	/// The late-bound counterparty channel transaction parameters.
	/// These parameters are populated at the point in the protocol where the counterparty provides them.
	pub fn get_counterparty_parameters(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::CounterpartyChannelTransactionParameters>> {
		let inner_val = &self.inner.counterparty_parameters;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::CounterpartyChannelTransactionParameters { inner: Clone::clone(inner_val) }))
	}
	/// The late-bound funding outpoint
	pub fn get_funding_outpoint(&self) -> Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>> {
		let inner_val = &self.inner.funding_outpoint;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: Clone::clone(inner_val) }))
	}
	/// The parent funding txid for a channel that has been spliced.
	///
	/// If a channel was funded with transaction A, and later spliced with transaction B, this field
	/// tracks the txid of transaction A.
	///
	/// See [`compute_funding_key_tweak`] and [`ChannelSigner::new_funding_pubkey`] for more context
	/// on how this may be used.
	///
	/// [`compute_funding_key_tweak`]: crate::sign::compute_funding_key_tweak
	/// [`ChannelSigner::new_funding_pubkey`]: crate::sign::ChannelSigner::new_funding_pubkey
	pub fn get_splice_parent_funding_txid(&self) -> Option<bitcoin::hash_types::Txid> {
		let inner_val = &self.inner.splice_parent_funding_txid;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The value locked in the channel, denominated in satoshis.
	pub fn get_channel_value_satoshis(&self) -> u64 {
		let inner_val = &self.inner.channel_value_satoshis;
		*inner_val
	}
}

/// Late-bound per-channel counterparty data used to build transactions.
#[derive(uniffi::Object)]
pub struct CounterpartyChannelTransactionParameters {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::CounterpartyChannelTransactionParameters,
}
#[uniffi::export]
impl CounterpartyChannelTransactionParameters {
	/// Constructs a new CounterpartyChannelTransactionParameters given each field
	#[uniffi::constructor]
	pub fn new(pubkeys_arg: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>, selected_contest_delay_arg: u16) -> Self {
		Self { inner: lightning::ln::chan_utils::CounterpartyChannelTransactionParameters {
			pubkeys: Clone::clone(&pubkeys_arg.inner),
			selected_contest_delay: selected_contest_delay_arg,
		} }
	}
	/// Serialize the CounterpartyChannelTransactionParameters object into a byte array which can be read by CounterpartyChannelTransactionParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a CounterpartyChannelTransactionParameters from a byte array, created by CounterpartyChannelTransactionParameters::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::CounterpartyChannelTransactionParameters as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(CounterpartyChannelTransactionParameters { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Counter-party public keys
	pub fn get_pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let inner_val = &self.inner.pubkeys;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: Clone::clone(inner_val) })
	}
	/// The contest delay selected by the counterparty, which applies to holder-broadcast transactions
	pub fn get_selected_contest_delay(&self) -> u16 {
		let inner_val = &self.inner.selected_contest_delay;
		*inner_val
	}
}

/// Information needed to build and sign a holder's commitment transaction.
///
/// The transaction is only signed once we are ready to broadcast.
#[derive(uniffi::Object)]
pub struct HolderCommitmentTransaction {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::HolderCommitmentTransaction,
}
#[uniffi::export]
impl HolderCommitmentTransaction {
	/// Serialize the HolderCommitmentTransaction object into a byte array which can be read by HolderCommitmentTransaction::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a HolderCommitmentTransaction from a byte array, created by HolderCommitmentTransaction::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::HolderCommitmentTransaction as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(HolderCommitmentTransaction { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// Our counterparty's signature for the transaction
	pub fn get_counterparty_sig(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_val = &self.inner.counterparty_sig;
		Clone::clone(inner_val)
	}
	/// All non-dust counterparty HTLC signatures, in the order they appear in the transaction
	pub fn get_counterparty_htlc_sigs(&self) -> Vec<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_val = &self.inner.counterparty_htlc_sigs;
		inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
}

/// A pre-built Bitcoin commitment transaction and its txid.
#[derive(uniffi::Object)]
pub struct BuiltCommitmentTransaction {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::BuiltCommitmentTransaction,
}
#[uniffi::export]
impl BuiltCommitmentTransaction {
	/// Serialize the BuiltCommitmentTransaction object into a byte array which can be read by BuiltCommitmentTransaction::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a BuiltCommitmentTransaction from a byte array, created by BuiltCommitmentTransaction::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::BuiltCommitmentTransaction as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(BuiltCommitmentTransaction { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The txid for the commitment transaction.
	///
	/// This is provided as a performance optimization, instead of calling transaction.txid()
	/// multiple times.
	pub fn get_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_val = &self.inner.txid;
		Clone::clone(inner_val)
	}
}

/// This class tracks the per-transaction information needed to build a closing transaction and will
/// actually build it and sign.
///
/// This class can be used inside a signer implementation to generate a signature given the relevant
/// secret key.
#[derive(uniffi::Object)]
pub struct ClosingTransaction {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::ClosingTransaction,
}

/// This class tracks the per-transaction information needed to build a commitment transaction and will
/// actually build it and sign.  It is used for holder transactions that we sign only when needed
/// and for transactions we sign for the counterparty.
///
/// This class can be used inside a signer implementation to generate a signature given the relevant
/// secret key.
#[derive(uniffi::Object)]
pub struct CommitmentTransaction {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::chan_utils::CommitmentTransaction,
}
#[uniffi::export]
impl CommitmentTransaction {
	/// Serialize the CommitmentTransaction object into a byte array which can be read by CommitmentTransaction::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a CommitmentTransaction from a byte array, created by CommitmentTransaction::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::chan_utils::CommitmentTransaction as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(CommitmentTransaction { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}
