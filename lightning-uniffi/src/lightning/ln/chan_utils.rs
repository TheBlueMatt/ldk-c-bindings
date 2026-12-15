// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Various utilities for building scripts related to channels. These are
//! largely of interest for those implementing the traits on [`crate::sign`] by hand.

/// Maximum number of in-flight HTLCs in each direction allowed by the lightning protocol.
///
/// 483 for non-zero-fee-commitment channels and 114 for zero-fee-commitment channels.
///
/// Actual maximums can be set equal to or below this value by each channel participant.
#[uniffi::export]
pub fn max_htlcs(channel_type: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> u16 {
	let mut ret = lightning::ln::chan_utils::max_htlcs(&*channel_type.inner.read().unwrap());
	ret
}

/// Gets the weight for an HTLC-Success transaction.
#[uniffi::export]
pub fn htlc_success_tx_weight(channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> u64 {
	let mut ret = lightning::ln::chan_utils::htlc_success_tx_weight(&*channel_type_features.inner.read().unwrap());
	ret
}

/// Gets the weight of a single input-output pair in externally funded HTLC-success transactions
#[uniffi::export]
pub fn aggregated_htlc_success_input_output_pair_weight(channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> u64 {
	let mut ret = lightning::ln::chan_utils::aggregated_htlc_success_input_output_pair_weight(&*channel_type_features.inner.read().unwrap());
	ret
}

/// Gets the weight for an HTLC-Timeout transaction.
#[uniffi::export]
pub fn htlc_timeout_tx_weight(channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> u64 {
	let mut ret = lightning::ln::chan_utils::htlc_timeout_tx_weight(&*channel_type_features.inner.read().unwrap());
	ret
}

/// Gets the weight of a single input-output pair in externally funded HTLC-timeout transactions
#[uniffi::export]
pub fn aggregated_htlc_timeout_input_output_pair_weight(channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> u64 {
	let mut ret = lightning::ln::chan_utils::aggregated_htlc_timeout_input_output_pair_weight(&*channel_type_features.inner.read().unwrap());
	ret
}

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

/// Check if a given input witness attempts to claim a HTLC.
#[uniffi::export]
pub fn htlc_claim_from_witness(witness: bitcoin::Witness) -> Option<crate::lightning::ln::chan_utils::HTLCClaim> {
	let mut ret = lightning::ln::chan_utils::HTLCClaim::from_witness(&witness);
	ret.map(|inner_ret| crate::lightning::ln::chan_utils::HTLCClaim::from_native(&inner_ret))
}

/// Build the commitment secret from the seed and the commitment number
#[uniffi::export]
pub fn build_commitment_secret(commitment_seed: crate::custom_types::Bytes32, idx: u64) -> crate::custom_types::Bytes32 {
	let mut ret = lightning::ln::chan_utils::build_commitment_secret(&(commitment_seed.0), idx);
	crate::custom_types::Bytes32(ret)
}

/// Build a closing transaction
#[uniffi::export]
pub fn build_closing_transaction(to_holder_value_sat: crate::custom_types::SatAmount, to_counterparty_value_sat: crate::custom_types::SatAmount, to_holder_script: bitcoin::script::ScriptBuf, to_counterparty_script: bitcoin::script::ScriptBuf, funding_outpoint: bitcoin::transaction::OutPoint) -> bitcoin::transaction::Transaction {
	let mut ret = lightning::ln::chan_utils::build_closing_transaction(to_holder_value_sat, to_counterparty_value_sat, to_holder_script, to_counterparty_script, funding_outpoint);
	ret
}

/// Implements the per-commitment secret storage scheme from
/// [BOLT 3](https://github.com/lightning/bolts/blob/dcbf8583976df087c79c3ce0b535311212e6812d/03-transactions.md#efficient-per-commitment-secret-storage).
///
/// Allows us to keep track of all of the revocation secrets of our counterparty in just 50*32 bytes
/// or so.
#[derive(uniffi::Object)]
#[uniffi::export(Eq)]
pub struct CounterpartyCommitmentSecrets {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::chan_utils::CounterpartyCommitmentSecrets>,
}
impl core::cmp::PartialEq for CounterpartyCommitmentSecrets {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl CounterpartyCommitmentSecrets {
	/// Serialize the CounterpartyCommitmentSecrets object into a byte array which can be read by CounterpartyCommitmentSecrets::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a CounterpartyCommitmentSecrets from a byte array, created by CounterpartyCommitmentSecrets::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::CounterpartyCommitmentSecrets as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this CounterpartyCommitmentSecrets: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates a new empty `CounterpartyCommitmentSecrets` structure.
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = <lightning::ln::chan_utils::CounterpartyCommitmentSecrets>::new();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns the minimum index of all stored secrets. Note that indexes start
	/// at 1 << 48 and get decremented by one for each new secret.
	pub fn get_min_seen_secret(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_min_seen_secret();
		ret
	}
	/// Inserts the `secret` at `idx`. Returns `Ok(())` if the secret
	/// was generated in accordance with BOLT 3 and is consistent with previous secrets.
	pub fn provide_secret(&self, idx: u64, secret: crate::custom_types::Bytes32) -> Result<(), crate::UnitError> {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.provide_secret(idx, secret.0);
		match ret {
			Ok(res) => Ok(()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns the secret at `idx`.
	/// Returns `None` if `idx` is < [`CounterpartyCommitmentSecrets::get_min_seen_secret`].
	pub fn get_secret(&self, idx: u64) -> Option<crate::custom_types::Bytes32> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_secret(idx);
		ret.map(|inner_ret| crate::custom_types::Bytes32(inner_ret))
	}
}

/// Derives a per-commitment-transaction private key (eg an htlc key or delayed_payment key)
/// from the base secret and the per_commitment_point.
#[uniffi::export]
pub fn derive_private_key(per_commitment_point: bitcoin::secp256k1::PublicKey, base_secret: bitcoin::secp256k1::SecretKey) -> bitcoin::secp256k1::SecretKey {
	let mut ret = lightning::ln::chan_utils::derive_private_key(&bitcoin::secp256k1::global::SECP256K1, &per_commitment_point, &base_secret);
	ret
}

/// Derives a per-commitment-transaction revocation key from its constituent parts.
///
/// Only the cheating participant owns a valid witness to propagate a revoked
/// commitment transaction, thus per_commitment_secret always come from cheater
/// and revocation_base_secret always come from punisher, which is the broadcaster
/// of the transaction spending with this key knowledge.
#[uniffi::export]
pub fn derive_private_revocation_key(per_commitment_secret: bitcoin::secp256k1::SecretKey, countersignatory_revocation_base_secret: bitcoin::secp256k1::SecretKey) -> bitcoin::secp256k1::SecretKey {
	let mut ret = lightning::ln::chan_utils::derive_private_revocation_key(&bitcoin::secp256k1::global::SECP256K1, &per_commitment_secret, &countersignatory_revocation_base_secret);
	ret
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
#[uniffi::export(Debug, Eq)]
pub struct TxCreationKeys {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::chan_utils::TxCreationKeys>,
}
impl core::fmt::Debug for TxCreationKeys {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for TxCreationKeys {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl TxCreationKeys {
	/// Constructs a new TxCreationKeys given each field
	#[uniffi::constructor]
	pub fn new(per_commitment_point_arg: bitcoin::secp256k1::PublicKey, revocation_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>, broadcaster_htlc_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey>, countersignatory_htlc_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey>, broadcaster_delayed_payment_key_arg: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentKey>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::chan_utils::TxCreationKeys {
			per_commitment_point: per_commitment_point_arg,
			revocation_key: { let inner_lock = revocation_key_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			broadcaster_htlc_key: { let inner_lock = broadcaster_htlc_key_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			countersignatory_htlc_key: { let inner_lock = countersignatory_htlc_key_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			broadcaster_delayed_payment_key: { let inner_lock = broadcaster_delayed_payment_key_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the TxCreationKeys object into a byte array which can be read by TxCreationKeys::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a TxCreationKeys from a byte array, created by TxCreationKeys::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::TxCreationKeys as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The broadcaster's per-commitment public key which was used to derive the other keys.
	pub fn get_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The broadcaster's per-commitment public key which was used to derive the other keys.
	pub fn set_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().per_commitment_point = val;
	}
	/// The revocation key which is used to allow the broadcaster of the commitment
	/// transaction to provide their counterparty the ability to punish them if they broadcast
	/// an old state.
	///
	/// The returned value is a copy: changing it does not change this TxCreationKeys. To change this
	/// TxCreationKeys, pass the changed value to `set_revocation_key`.
	pub fn get_revocation_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).revocation_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::RevocationKey { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The revocation key which is used to allow the broadcaster of the commitment
	/// transaction to provide their counterparty the ability to punish them if they broadcast
	/// an old state.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxCreationKeys.
	pub fn set_revocation_key(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>) {
		self.inner.write().unwrap().revocation_key = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Broadcaster's HTLC Key
	///
	/// The returned value is a copy: changing it does not change this TxCreationKeys. To change this
	/// TxCreationKeys, pass the changed value to `set_broadcaster_htlc_key`.
	pub fn get_broadcaster_htlc_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).broadcaster_htlc_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::HtlcKey { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Broadcaster's HTLC Key
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxCreationKeys.
	pub fn set_broadcaster_htlc_key(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey>) {
		self.inner.write().unwrap().broadcaster_htlc_key = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Countersignatory's HTLC Key
	///
	/// The returned value is a copy: changing it does not change this TxCreationKeys. To change this
	/// TxCreationKeys, pass the changed value to `set_countersignatory_htlc_key`.
	pub fn get_countersignatory_htlc_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).countersignatory_htlc_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::HtlcKey { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Countersignatory's HTLC Key
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxCreationKeys.
	pub fn set_countersignatory_htlc_key(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcKey>) {
		self.inner.write().unwrap().countersignatory_htlc_key = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Broadcaster's Payment Key (which isn't allowed to be spent from for some delay)
	///
	/// The returned value is a copy: changing it does not change this TxCreationKeys. To change this
	/// TxCreationKeys, pass the changed value to `set_broadcaster_delayed_payment_key`.
	pub fn get_broadcaster_delayed_payment_key(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).broadcaster_delayed_payment_key;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::DelayedPaymentKey { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Broadcaster's Payment Key (which isn't allowed to be spent from for some delay)
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this TxCreationKeys.
	pub fn set_broadcaster_delayed_payment_key(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentKey>) {
		self.inner.write().unwrap().broadcaster_delayed_payment_key = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this TxCreationKeys: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create per-state keys from channel base points and the per-commitment point.
	/// Key set is asymmetric and can't be used as part of counter-signatory set of transactions.
	#[uniffi::constructor]
	pub fn derive_new(per_commitment_point: bitcoin::secp256k1::PublicKey, broadcaster_delayed_payment_base: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentBasepoint>, broadcaster_htlc_base: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint>, countersignatory_revocation_base: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, countersignatory_htlc_base: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint>) -> Self {
		let mut ret = <lightning::ln::chan_utils::TxCreationKeys>::derive_new(&bitcoin::secp256k1::global::SECP256K1, &per_commitment_point, &*broadcaster_delayed_payment_base.inner.read().unwrap(), &*broadcaster_htlc_base.inner.read().unwrap(), &*countersignatory_revocation_base.inner.read().unwrap(), &*countersignatory_htlc_base.inner.read().unwrap());
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Generate per-state keys from channel static keys.
	/// Key set is asymmetric and can't be used as part of counter-signatory set of transactions.
	#[uniffi::constructor]
	pub fn from_channel_static_keys(per_commitment_point: bitcoin::secp256k1::PublicKey, broadcaster_keys: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>, countersignatory_keys: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>) -> Self {
		let mut ret = <lightning::ln::chan_utils::TxCreationKeys>::from_channel_static_keys(&per_commitment_point, &*broadcaster_keys.inner.read().unwrap(), &*countersignatory_keys.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// One counterparty's public keys which do not change over the life of a channel.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ChannelPublicKeys {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::chan_utils::ChannelPublicKeys>,
}
impl core::fmt::Debug for ChannelPublicKeys {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelPublicKeys {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelPublicKeys {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelPublicKeys {
	/// Constructs a new ChannelPublicKeys given each field
	#[uniffi::constructor]
	pub fn new(funding_pubkey_arg: bitcoin::secp256k1::PublicKey, revocation_basepoint_arg: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>, payment_point_arg: bitcoin::secp256k1::PublicKey, delayed_payment_basepoint_arg: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentBasepoint>, htlc_basepoint_arg: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::chan_utils::ChannelPublicKeys {
			funding_pubkey: funding_pubkey_arg,
			revocation_basepoint: { let inner_lock = revocation_basepoint_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			payment_point: payment_point_arg,
			delayed_payment_basepoint: { let inner_lock = delayed_payment_basepoint_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			htlc_basepoint: { let inner_lock = htlc_basepoint_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Serialize the ChannelPublicKeys object into a byte array which can be read by ChannelPublicKeys::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelPublicKeys from a byte array, created by ChannelPublicKeys::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::ChannelPublicKeys as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The public key which is used to sign all commitment transactions, as it appears in the
	/// on-chain channel lock-in 2-of-2 multisig output.
	pub fn get_funding_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).funding_pubkey;
		Clone::clone(inner_val)
	}
	/// The public key which is used to sign all commitment transactions, as it appears in the
	/// on-chain channel lock-in 2-of-2 multisig output.
	pub fn set_funding_pubkey(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().funding_pubkey = val;
	}
	/// The base point which is used (with [`RevocationKey::from_basepoint`]) to derive per-commitment
	/// revocation keys. This is combined with the per-commitment-secret generated by the
	/// counterparty to create a secret which the counterparty can reveal to revoke previous
	/// states.
	///
	/// The returned value is a copy: changing it does not change this ChannelPublicKeys. To change this
	/// ChannelPublicKeys, pass the changed value to `set_revocation_basepoint`.
	pub fn get_revocation_basepoint(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).revocation_basepoint;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::RevocationBasepoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The base point which is used (with [`RevocationKey::from_basepoint`]) to derive per-commitment
	/// revocation keys. This is combined with the per-commitment-secret generated by the
	/// counterparty to create a secret which the counterparty can reveal to revoke previous
	/// states.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelPublicKeys.
	pub fn set_revocation_basepoint(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationBasepoint>) {
		self.inner.write().unwrap().revocation_basepoint = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The public key on which the non-broadcaster (ie the countersignatory) receives an immediately
	/// spendable primary channel balance on the broadcaster's commitment transaction. This key is
	/// static across every commitment transaction.
	pub fn get_payment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_point;
		Clone::clone(inner_val)
	}
	/// The public key on which the non-broadcaster (ie the countersignatory) receives an immediately
	/// spendable primary channel balance on the broadcaster's commitment transaction. This key is
	/// static across every commitment transaction.
	pub fn set_payment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().payment_point = val;
	}
	/// The base point which is used (with derive_public_key) to derive a per-commitment payment
	/// public key which receives non-HTLC-encumbered funds which are only available for spending
	/// after some delay (or can be claimed via the revocation path).
	///
	/// The returned value is a copy: changing it does not change this ChannelPublicKeys. To change this
	/// ChannelPublicKeys, pass the changed value to `set_delayed_payment_basepoint`.
	pub fn get_delayed_payment_basepoint(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentBasepoint> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).delayed_payment_basepoint;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::DelayedPaymentBasepoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The base point which is used (with derive_public_key) to derive a per-commitment payment
	/// public key which receives non-HTLC-encumbered funds which are only available for spending
	/// after some delay (or can be claimed via the revocation path).
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelPublicKeys.
	pub fn set_delayed_payment_basepoint(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentBasepoint>) {
		self.inner.write().unwrap().delayed_payment_basepoint = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The base point which is used (with derive_public_key) to derive a per-commitment public key
	/// which is used to encumber HTLC-in-flight outputs.
	///
	/// The returned value is a copy: changing it does not change this ChannelPublicKeys. To change this
	/// ChannelPublicKeys, pass the changed value to `set_htlc_basepoint`.
	pub fn get_htlc_basepoint(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_basepoint;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::HtlcBasepoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The base point which is used (with derive_public_key) to derive a per-commitment public key
	/// which is used to encumber HTLC-in-flight outputs.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelPublicKeys.
	pub fn set_htlc_basepoint(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::HtlcBasepoint>) {
		self.inner.write().unwrap().htlc_basepoint = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this ChannelPublicKeys: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// The exact length of the script returned by [`get_revokeable_redeemscript`] for a given
/// `contest_delay`.
///
/// This is always at most [`REVOKEABLE_REDEEMSCRIPT_MAX_LENGTH`], and shorter when `contest_delay`
/// encodes to fewer than the maximum 4 bytes.
#[uniffi::export]
pub fn revokeable_redeemscript_len(contest_delay: u16) -> u64 {
	let mut ret = lightning::ln::chan_utils::revokeable_redeemscript_len(contest_delay);
	ret as u64
}

/// A script either spendable by the revocation
/// key or the broadcaster_delayed_payment_key and satisfying the relative-locktime OP_CSV constrain.
/// Encumbering a `to_holder` output on a commitment transaction or 2nd-stage HTLC transactions.
#[uniffi::export]
pub fn get_revokeable_redeemscript(revocation_key: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>, contest_delay: u16, broadcaster_delayed_payment_key: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentKey>) -> bitcoin::script::ScriptBuf {
	let mut ret = lightning::ln::chan_utils::get_revokeable_redeemscript(&*revocation_key.inner.read().unwrap(), contest_delay, &*broadcaster_delayed_payment_key.inner.read().unwrap());
	ret
}

/// Returns the script for the countersigner's (i.e. non-broadcaster's) output on a commitment
/// transaction based on the channel type.
#[uniffi::export]
pub fn get_countersigner_payment_script(channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>, payment_key: bitcoin::secp256k1::PublicKey) -> bitcoin::script::ScriptBuf {
	let mut ret = lightning::ln::chan_utils::get_countersigner_payment_script(&*channel_type_features.inner.read().unwrap(), &payment_key);
	ret
}

/// Information about an HTLC as it appears in a commitment transaction
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct HTLCOutputInCommitment {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::chan_utils::HTLCOutputInCommitment>,
}
impl core::fmt::Debug for HTLCOutputInCommitment {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for HTLCOutputInCommitment {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl HTLCOutputInCommitment {
	/// Constructs a new HTLCOutputInCommitment given each field
	#[uniffi::constructor]
	pub fn new(offered_arg: bool, amount_msat_arg: u64, cltv_expiry_arg: u32, payment_hash_arg: lightning_types::payment::PaymentHash, transaction_output_index_arg: Option<u32>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::chan_utils::HTLCOutputInCommitment {
			offered: offered_arg,
			amount_msat: amount_msat_arg,
			cltv_expiry: cltv_expiry_arg,
			payment_hash: payment_hash_arg,
			transaction_output_index: transaction_output_index_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// Serialize the HTLCOutputInCommitment object into a byte array which can be read by HTLCOutputInCommitment::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HTLCOutputInCommitment from a byte array, created by HTLCOutputInCommitment::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::HTLCOutputInCommitment as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Whether the HTLC was \"offered\" (ie outbound in relation to this commitment transaction).
	/// Note that this is not the same as whether it is ountbound *from us*. To determine that you
	/// need to compare this value to whether the commitment transaction in question is that of
	/// the counterparty or our own.
	pub fn get_offered(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).offered;
		*inner_val
	}
	/// Whether the HTLC was \"offered\" (ie outbound in relation to this commitment transaction).
	/// Note that this is not the same as whether it is ountbound *from us*. To determine that you
	/// need to compare this value to whether the commitment transaction in question is that of
	/// the counterparty or our own.
	pub fn set_offered(&self, val: bool) {
		self.inner.write().unwrap().offered = val;
	}
	/// The value, in msat, of the HTLC. The value as it appears in the commitment transaction is
	/// this divided by 1000.
	pub fn get_amount_msat(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).amount_msat;
		*inner_val
	}
	/// The value, in msat, of the HTLC. The value as it appears in the commitment transaction is
	/// this divided by 1000.
	pub fn set_amount_msat(&self, val: u64) {
		self.inner.write().unwrap().amount_msat = val;
	}
	/// The CLTV lock-time at which this HTLC expires.
	pub fn get_cltv_expiry(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).cltv_expiry;
		*inner_val
	}
	/// The CLTV lock-time at which this HTLC expires.
	pub fn set_cltv_expiry(&self, val: u32) {
		self.inner.write().unwrap().cltv_expiry = val;
	}
	/// The hash of the preimage which unlocks this HTLC.
	pub fn get_payment_hash(&self) -> lightning_types::payment::PaymentHash {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_hash;
		Clone::clone(inner_val)
	}
	/// The hash of the preimage which unlocks this HTLC.
	pub fn set_payment_hash(&self, val: lightning_types::payment::PaymentHash) {
		self.inner.write().unwrap().payment_hash = val;
	}
	/// The position within the commitment transactions' outputs. This may be None if the value is
	/// below the dust limit (in which case no output appears in the commitment transaction and the
	/// value is spent to additional transaction fees).
	pub fn get_transaction_output_index(&self) -> Option<u32> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).transaction_output_index;
		inner_val.as_ref().map(|inner_val| *inner_val)
	}
	/// The position within the commitment transactions' outputs. This may be None if the value is
	/// below the dust limit (in which case no output appears in the commitment transaction and the
	/// value is spent to additional transaction fees).
	pub fn set_transaction_output_index(&self, val: Option<u32>) {
		self.inner.write().unwrap().transaction_output_index = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this HTLCOutputInCommitment: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Converts HTLC's value with millisatoshi precision into [bitcoin::Amount] with satoshi precision.
	/// Typically this conversion is needed when transitioning from LN into base-layer Bitcoin,
	/// e. g. in commitment transactions.
	pub fn to_bitcoin_amount(&self) -> crate::custom_types::SatAmount {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_bitcoin_amount();
		ret
	}
}

/// Gets the witness redeemscript for an HTLC output in a commitment transaction. Note that htlc
/// does not need to have its previous_output_index filled.
#[uniffi::export]
pub fn get_htlc_redeemscript(htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>, channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>, keys: std::sync::Arc<crate::lightning::ln::chan_utils::TxCreationKeys>) -> bitcoin::script::ScriptBuf {
	let mut ret = lightning::ln::chan_utils::get_htlc_redeemscript(&*htlc.inner.read().unwrap(), &*channel_type_features.inner.read().unwrap(), &*keys.inner.read().unwrap());
	ret
}

/// Gets the redeemscript for a funding output from the two funding public keys.
/// Note that the order of funding public keys does not matter.
#[uniffi::export]
pub fn make_funding_redeemscript(broadcaster: bitcoin::secp256k1::PublicKey, countersignatory: bitcoin::secp256k1::PublicKey) -> bitcoin::script::ScriptBuf {
	let mut ret = lightning::ln::chan_utils::make_funding_redeemscript(&broadcaster, &countersignatory);
	ret
}

/// Builds an unsigned HTLC-Success or HTLC-Timeout transaction from the given channel and HTLC
/// parameters. This is used by [`TrustedCommitmentTransaction::get_htlc_sigs`] to fetch the
/// transaction which needs signing, and can be used to construct an HTLC transaction which is
/// broadcastable given a counterparty HTLC signature.
///
/// Panics if htlc.transaction_output_index.is_none() (as such HTLCs do not appear in the
/// commitment transaction).
#[uniffi::export]
pub fn build_htlc_transaction(commitment_txid: bitcoin::hash_types::Txid, feerate_per_kw: u32, contest_delay: u16, htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>, channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>, broadcaster_delayed_payment_key: std::sync::Arc<crate::lightning::ln::channel_keys::DelayedPaymentKey>, revocation_key: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>) -> bitcoin::transaction::Transaction {
	let mut ret = lightning::ln::chan_utils::build_htlc_transaction(&commitment_txid, feerate_per_kw, contest_delay, &*htlc.inner.read().unwrap(), &*channel_type_features.inner.read().unwrap(), &*broadcaster_delayed_payment_key.inner.read().unwrap(), &*revocation_key.inner.read().unwrap());
	ret
}

/// Returns the witness required to satisfy and spend a HTLC input.
#[uniffi::export]
pub fn build_htlc_input_witness(local_sig: bitcoin::secp256k1::ecdsa::Signature, remote_sig: bitcoin::secp256k1::ecdsa::Signature, preimage: Option<lightning_types::payment::PaymentPreimage>, redeem_script: bitcoin::script::ScriptBuf, channel_type_features: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) -> bitcoin::Witness {
	let mut ret = lightning::ln::chan_utils::build_htlc_input_witness(&local_sig, &remote_sig, &(preimage.map(|inner_arg| inner_arg)), &redeem_script, &*channel_type_features.inner.read().unwrap());
	ret
}

/// Gets the witnessScript for the to_remote output when anchors are enabled.
#[uniffi::export]
pub fn get_to_countersigner_keyed_anchor_redeemscript(payment_point: bitcoin::secp256k1::PublicKey) -> bitcoin::script::ScriptBuf {
	let mut ret = lightning::ln::chan_utils::get_to_countersigner_keyed_anchor_redeemscript(&payment_point);
	ret
}

/// Gets the script_pubkey for a shared anchor
#[uniffi::export]
pub fn shared_anchor_script_pubkey() -> bitcoin::script::ScriptBuf {
	let mut ret = lightning::ln::chan_utils::shared_anchor_script_pubkey();
	ret
}

/// Gets the witnessScript for a keyed anchor (non-zero-fee-commitments) output from the funding
/// public key.
///
/// The witness in the spending input must be:
/// <BIP 143 funding_signature>
/// After 16 blocks of confirmation, an alternative satisfying witness could be:
/// <>
/// (empty vector required to satisfy compliance with MINIMALIF-standard rule)
#[uniffi::export]
pub fn get_keyed_anchor_redeemscript(funding_pubkey: bitcoin::secp256k1::PublicKey) -> bitcoin::script::ScriptBuf {
	let mut ret = lightning::ln::chan_utils::get_keyed_anchor_redeemscript(&funding_pubkey);
	ret
}

/// Returns the witness required to satisfy and spend a keyed anchor (non-zero-fee-commitments)
/// input.
#[uniffi::export]
pub fn build_keyed_anchor_input_witness(funding_key: bitcoin::secp256k1::PublicKey, funding_sig: bitcoin::secp256k1::ecdsa::Signature) -> bitcoin::Witness {
	let mut ret = lightning::ln::chan_utils::build_keyed_anchor_input_witness(&funding_key, &funding_sig);
	ret
}

/// Per-channel data used to build transactions in conjunction with the per-commitment data (CommitmentTransaction).
/// The fields are organized by holder/counterparty.
///
/// Normally, this is converted to the broadcaster/countersignatory-organized DirectedChannelTransactionParameters
/// before use, via the as_holder_broadcastable and as_counterparty_broadcastable functions.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ChannelTransactionParameters {
	/// The underlying native Rust object, shared with the views borrowing from it: whatever
	/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under
	/// a live view
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::ln::chan_utils::ChannelTransactionParameters>>,
}
impl core::fmt::Debug for ChannelTransactionParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&**self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelTransactionParameters {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&**self.inner.read().unwrap(), &**other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ChannelTransactionParameters {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&**self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ChannelTransactionParameters {
	/// Constructs a new ChannelTransactionParameters given each field
	#[uniffi::constructor]
	pub fn new(holder_pubkeys_arg: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>, holder_selected_contest_delay_arg: u16, is_outbound_from_holder_arg: bool, counterparty_parameters_arg: Option<std::sync::Arc<crate::lightning::ln::chan_utils::CounterpartyChannelTransactionParameters>>, funding_outpoint_arg: Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>>, splice_parent_funding_txid_arg: Option<bitcoin::hash_types::Txid>, channel_type_features_arg: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>, channel_value_satoshis_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(std::sync::Arc::new(lightning::ln::chan_utils::ChannelTransactionParameters {
			holder_pubkeys: { let inner_lock = holder_pubkeys_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			holder_selected_contest_delay: holder_selected_contest_delay_arg,
			is_outbound_from_holder: is_outbound_from_holder_arg,
			counterparty_parameters: counterparty_parameters_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			funding_outpoint: funding_outpoint_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			splice_parent_funding_txid: splice_parent_funding_txid_arg.map(|inner_arg| inner_arg),
			channel_type_features: { let inner_lock = channel_type_features_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			channel_value_satoshis: channel_value_satoshis_arg,
		})) }
	}
	/// Serialize the ChannelTransactionParameters object into a byte array which can be read by ChannelTransactionParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&**self.inner.read().unwrap())
	}
	/// Read a ChannelTransactionParameters from a byte array, created by ChannelTransactionParameters::write, given the
	/// additional arguments its deserialization requires.
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>, arg_a: Option<u64>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		let args = arg_a.map(|inner_arg| inner_arg);
		match <lightning::ln::chan_utils::ChannelTransactionParameters as lightning::util::ser::ReadableArgs<Option<u64>>>::read(&mut &ser[..], args) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Holder public keys
	///
	/// The returned value is a copy: changing it does not change this ChannelTransactionParameters. To change this
	/// ChannelTransactionParameters, pass the changed value to `set_holder_pubkeys`.
	pub fn get_holder_pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).holder_pubkeys;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Holder public keys
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelTransactionParameters.
	pub fn set_holder_pubkeys(&self, val: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).holder_pubkeys = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The contest delay selected by the holder, which applies to counterparty-broadcast transactions
	pub fn get_holder_selected_contest_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).holder_selected_contest_delay;
		*inner_val
	}
	/// The contest delay selected by the holder, which applies to counterparty-broadcast transactions
	pub fn set_holder_selected_contest_delay(&self, val: u16) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).holder_selected_contest_delay = val;
	}
	/// Whether the holder is the initiator of this channel.
	/// This is an input to the commitment number obscure factor computation.
	pub fn get_is_outbound_from_holder(&self) -> bool {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).is_outbound_from_holder;
		*inner_val
	}
	/// Whether the holder is the initiator of this channel.
	/// This is an input to the commitment number obscure factor computation.
	pub fn set_is_outbound_from_holder(&self, val: bool) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).is_outbound_from_holder = val;
	}
	/// The late-bound counterparty channel transaction parameters.
	/// These parameters are populated at the point in the protocol where the counterparty provides them.
	///
	/// The returned value is a copy: changing it does not change this ChannelTransactionParameters. To change this
	/// ChannelTransactionParameters, pass the changed value to `set_counterparty_parameters`.
	pub fn get_counterparty_parameters(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::CounterpartyChannelTransactionParameters>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).counterparty_parameters;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::CounterpartyChannelTransactionParameters { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The late-bound counterparty channel transaction parameters.
	/// These parameters are populated at the point in the protocol where the counterparty provides them.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelTransactionParameters.
	pub fn set_counterparty_parameters(&self, val: Option<std::sync::Arc<crate::lightning::ln::chan_utils::CounterpartyChannelTransactionParameters>>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).counterparty_parameters = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The late-bound funding outpoint
	///
	/// The returned value is a copy: changing it does not change this ChannelTransactionParameters. To change this
	/// ChannelTransactionParameters, pass the changed value to `set_funding_outpoint`.
	pub fn get_funding_outpoint(&self) -> Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).funding_outpoint;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The late-bound funding outpoint
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelTransactionParameters.
	pub fn set_funding_outpoint(&self, val: Option<std::sync::Arc<crate::lightning::chain::transaction::OutPoint>>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).funding_outpoint = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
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
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).splice_parent_funding_txid;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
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
	pub fn set_splice_parent_funding_txid(&self, val: Option<bitcoin::hash_types::Txid>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).splice_parent_funding_txid = val.map(|inner_arg| inner_arg);
	}
	/// This channel's type, as negotiated during channel open. For old objects where this field
	/// wasn't serialized, it will default to static_remote_key at deserialization.
	///
	/// The returned value is a copy: changing it does not change this ChannelTransactionParameters. To change this
	/// ChannelTransactionParameters, pass the changed value to `set_channel_type_features`.
	pub fn get_channel_type_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).channel_type_features;
		std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// This channel's type, as negotiated during channel open. For old objects where this field
	/// wasn't serialized, it will default to static_remote_key at deserialization.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelTransactionParameters.
	pub fn set_channel_type_features(&self, val: std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures>) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).channel_type_features = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The value locked in the channel, denominated in satoshis.
	pub fn get_channel_value_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&**inner_lock).channel_value_satoshis;
		*inner_val
	}
	/// The value locked in the channel, denominated in satoshis.
	pub fn set_channel_value_satoshis(&self, val: u64) {
		std::sync::Arc::make_mut(&mut *self.inner.write().unwrap()).channel_value_satoshis = val;
	}
	/// Creates a copy of this ChannelTransactionParameters: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&**self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(native_copy)) })
	}
	/// Whether the late bound parameters are populated.
	pub fn is_populated(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.is_populated();
		ret
	}
	/// Returns the counterparty's pubkeys.
	///
	/// The returned value is a copy: changing it does not change this ChannelTransactionParameters.
	pub fn counterparty_pubkeys(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.counterparty_pubkeys();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Convert the holder/counterparty parameters to broadcaster/countersignatory-organized parameters,
	/// given that the holder is the broadcaster.
	///
	/// self.is_populated() must be true before calling this function.
	///
	/// The returned DirectedChannelTransactionParameters is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn as_holder_broadcastable(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::ln::chan_utils::DirectedChannelTransactionParametersLifetime>::try_new(view_owner, |view_this: &lightning::ln::chan_utils::ChannelTransactionParameters| {
			let mut ret = view_this.as_holder_broadcastable();
			Ok::<_, core::convert::Infallible>((ret, ()))
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }
	}
	/// Convert the holder/counterparty parameters to broadcaster/countersignatory-organized parameters,
	/// given that the counterparty is the broadcaster.
	///
	/// self.is_populated() must be true before calling this function.
	///
	/// The returned DirectedChannelTransactionParameters is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn as_counterparty_broadcastable(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::ln::chan_utils::DirectedChannelTransactionParametersLifetime>::try_new(view_owner, |view_this: &lightning::ln::chan_utils::ChannelTransactionParameters| {
			let mut ret = view_this.as_counterparty_broadcastable();
			Ok::<_, core::convert::Infallible>((ret, ()))
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }
	}
}

/// Late-bound per-channel counterparty data used to build transactions.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct CounterpartyChannelTransactionParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::chan_utils::CounterpartyChannelTransactionParameters>,
}
impl core::fmt::Debug for CounterpartyChannelTransactionParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CounterpartyChannelTransactionParameters {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for CounterpartyChannelTransactionParameters {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl CounterpartyChannelTransactionParameters {
	/// Constructs a new CounterpartyChannelTransactionParameters given each field
	#[uniffi::constructor]
	pub fn new(pubkeys_arg: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>, selected_contest_delay_arg: u16) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::chan_utils::CounterpartyChannelTransactionParameters {
			pubkeys: { let inner_lock = pubkeys_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			selected_contest_delay: selected_contest_delay_arg,
		}) }
	}
	/// Serialize the CounterpartyChannelTransactionParameters object into a byte array which can be read by CounterpartyChannelTransactionParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a CounterpartyChannelTransactionParameters from a byte array, created by CounterpartyChannelTransactionParameters::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::CounterpartyChannelTransactionParameters as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Counter-party public keys
	///
	/// The returned value is a copy: changing it does not change this CounterpartyChannelTransactionParameters. To change this
	/// CounterpartyChannelTransactionParameters, pass the changed value to `set_pubkeys`.
	pub fn get_pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).pubkeys;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// Counter-party public keys
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CounterpartyChannelTransactionParameters.
	pub fn set_pubkeys(&self, val: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys>) {
		self.inner.write().unwrap().pubkeys = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The contest delay selected by the counterparty, which applies to holder-broadcast transactions
	pub fn get_selected_contest_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).selected_contest_delay;
		*inner_val
	}
	/// The contest delay selected by the counterparty, which applies to holder-broadcast transactions
	pub fn set_selected_contest_delay(&self, val: u16) {
		self.inner.write().unwrap().selected_contest_delay = val;
	}
	/// Creates a copy of this CounterpartyChannelTransactionParameters: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// Static channel fields used to build transactions given per-commitment fields, organized by
/// broadcaster/countersignatory.
///
/// This is derived from the holder/counterparty-organized ChannelTransactionParameters via the
/// as_holder_broadcastable and as_counterparty_broadcastable functions.
///
/// This is a view of the ChannelTransactionParameters whose method returned it, as that object was at the time:
/// later changes to the ChannelTransactionParameters do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct DirectedChannelTransactionParameters {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<DirectedChannelTransactionParametersLifetime>>>,
}
/// Names the native DirectedChannelTransactionParameters at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct DirectedChannelTransactionParametersLifetime;
impl crate::GuardLifetime for DirectedChannelTransactionParametersLifetime {
	type Guard<'a> = lightning::ln::chan_utils::DirectedChannelTransactionParameters<'a>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::ln::chan_utils::DirectedChannelTransactionParameters<'static>) -> &'s lightning::ln::chan_utils::DirectedChannelTransactionParameters<'a> { guard }
}
#[uniffi::export]
impl DirectedChannelTransactionParameters {
	/// Get the channel pubkeys for the broadcaster
	///
	/// The returned value is a copy: changing it does not change this DirectedChannelTransactionParameters.
	pub fn broadcaster_pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = this_guard.broadcaster_pubkeys();
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Get the channel pubkeys for the countersignatory
	///
	/// The returned value is a copy: changing it does not change this DirectedChannelTransactionParameters.
	pub fn countersignatory_pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = this_guard.countersignatory_pubkeys();
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Get the contest delay applicable to the transactions.
	/// Note that the contest delay was selected by the countersignatory.
	pub fn contest_delay(&self) -> u16 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = this_guard.contest_delay();
		ret
	}
	/// Whether the channel is outbound from the broadcaster.
	///
	/// The boolean representing the side that initiated the channel is
	/// an input to the commitment number obscure factor computation.
	pub fn is_outbound(&self) -> bool {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = this_guard.is_outbound();
		ret
	}
	/// The funding outpoint
	pub fn funding_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = this_guard.funding_outpoint();
		ret
	}
	/// The type of channel these parameters are for
	///
	/// The returned value is a copy: changing it does not change this DirectedChannelTransactionParameters.
	pub fn channel_type_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = this_guard.channel_type_features();
		std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The value locked in the channel, denominated in satoshis.
	pub fn channel_value_satoshis(&self) -> u64 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = this_guard.channel_value_satoshis();
		ret
	}
	/// Releases the native DirectedChannelTransactionParameters and this view's share of the ChannelTransactionParameters it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
}

/// Information needed to build and sign a holder's commitment transaction.
///
/// The transaction is only signed once we are ready to broadcast.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct HolderCommitmentTransaction {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::chan_utils::HolderCommitmentTransaction>,
}
impl core::fmt::Debug for HolderCommitmentTransaction {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for HolderCommitmentTransaction {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl HolderCommitmentTransaction {
	/// Serialize the HolderCommitmentTransaction object into a byte array which can be read by HolderCommitmentTransaction::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HolderCommitmentTransaction from a byte array, created by HolderCommitmentTransaction::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::HolderCommitmentTransaction as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Our counterparty's signature for the transaction
	pub fn get_counterparty_sig(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).counterparty_sig;
		Clone::clone(inner_val)
	}
	/// Our counterparty's signature for the transaction
	pub fn set_counterparty_sig(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().counterparty_sig = val;
	}
	/// All non-dust counterparty HTLC signatures, in the order they appear in the transaction
	pub fn get_counterparty_htlc_sigs(&self) -> Vec<bitcoin::secp256k1::ecdsa::Signature> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).counterparty_htlc_sigs;
		inner_val.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// All non-dust counterparty HTLC signatures, in the order they appear in the transaction
	pub fn set_counterparty_htlc_sigs(&self, val: Vec<bitcoin::secp256k1::ecdsa::Signature>) {
		self.inner.write().unwrap().counterparty_htlc_sigs = val.into_iter().map(|inner_arg| inner_arg).collect();
	}
	/// Creates a copy of this HolderCommitmentTransaction: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Create a new holder transaction with the given counterparty signatures.
	/// The funding keys are used to figure out which signature should go first when building the transaction for broadcast.
	#[uniffi::constructor]
	pub fn new(commitment_tx: std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction>, counterparty_sig: bitcoin::secp256k1::ecdsa::Signature, counterparty_htlc_sigs: Vec<bitcoin::secp256k1::ecdsa::Signature>, holder_funding_key: bitcoin::secp256k1::PublicKey, counterparty_funding_key: bitcoin::secp256k1::PublicKey) -> Self {
		let mut ret = <lightning::ln::chan_utils::HolderCommitmentTransaction>::new({ let inner_lock = commitment_tx.inner.read().unwrap(); Clone::clone(&**inner_lock) }, counterparty_sig, counterparty_htlc_sigs.into_iter().map(|inner_arg| inner_arg).collect(), &holder_funding_key, &counterparty_funding_key);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// The `CommitmentTransaction` which this HolderCommitmentTransaction dereferences to (the native type's `Deref`
	/// implementation).
	///
	/// The returned value is a copy: changing it does not change this HolderCommitmentTransaction.
	pub fn as_commitment_transaction(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction> {
		let this_guard = self.inner.read().unwrap();
		let mut ret = <lightning::ln::chan_utils::HolderCommitmentTransaction as core::ops::Deref>::deref(&*this_guard);
		std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
	}
	/// The backwards-counting commitment number
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.)
	pub fn commitment_number(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.commitment_number();
		ret
	}
	/// The per commitment point used by the broadcaster.
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.)
	pub fn per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.per_commitment_point();
		ret
	}
	/// The value to be sent to the broadcaster
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.)
	pub fn to_broadcaster_value_sat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_broadcaster_value_sat();
		ret
	}
	/// The value to be sent to the counterparty
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.)
	pub fn to_countersignatory_value_sat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_countersignatory_value_sat();
		ret
	}
	/// The feerate paid per 1000-weight-unit we negotiated with our
	/// peer for this commitment transaction. Note that the actual
	/// feerate of the commitment transaction may be higher than the
	/// negotiated feerate.
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.)
	pub fn negotiated_feerate_per_kw(&self) -> u32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.negotiated_feerate_per_kw();
		ret
	}
	/// The non-dust HTLCs (direction, amt, height expiration, hash, transaction output index)
	/// which were included in this commitment transaction in output order.
	/// The transaction index is always populated.
	///
	/// The returned value is a copy: changing it does not change this HolderCommitmentTransaction.
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.)
	pub fn nondust_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.nondust_htlcs();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Trust our pre-built transaction and derived transaction creation public keys.
	///
	/// Applies a wrapper which allows access to these fields.
	///
	/// This should only be used if you fully trust the builder of this object.  It should not
	/// be used by an external signer - instead use the verify function.
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.
	/// The returned TrustedCommitmentTransaction is a view of a copy of that CommitmentTransaction
	/// as it is now: later changes to this object do not show through it.)
	pub fn trust(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::TrustedCommitmentTransaction> {
		let view_owner = {
			let this_guard = self.inner.read().unwrap();
			let mut ret = <lightning::ln::chan_utils::HolderCommitmentTransaction as core::ops::Deref>::deref(&*this_guard);
			std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
		};
		crate::lightning::ln::chan_utils::CommitmentTransaction::trust(&view_owner)
	}
	/// Verify our pre-built transaction and derived transaction creation public keys.
	///
	/// Applies a wrapper which allows access to these fields.
	///
	/// An external validating signer must call this method before signing
	/// or using the built transaction.
	///
	/// (A method of `CommitmentTransaction`, which this HolderCommitmentTransaction dereferences to.
	/// The returned TrustedCommitmentTransaction is a view of a copy of that CommitmentTransaction
	/// as it is now: later changes to this object do not show through it.)
	pub fn verify(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters>) -> Result<std::sync::Arc<crate::lightning::ln::chan_utils::TrustedCommitmentTransaction>, crate::UnitError> {
		let view_owner = {
			let this_guard = self.inner.read().unwrap();
			let mut ret = <lightning::ln::chan_utils::HolderCommitmentTransaction as core::ops::Deref>::deref(&*this_guard);
			std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
		};
		crate::lightning::ln::chan_utils::CommitmentTransaction::verify(&view_owner, channel_parameters)
	}
}

/// A pre-built Bitcoin commitment transaction and its txid.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct BuiltCommitmentTransaction {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::chan_utils::BuiltCommitmentTransaction>,
}
impl core::fmt::Debug for BuiltCommitmentTransaction {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl BuiltCommitmentTransaction {
	/// Constructs a new BuiltCommitmentTransaction given each field
	#[uniffi::constructor]
	pub fn new(transaction_arg: bitcoin::transaction::Transaction, txid_arg: bitcoin::hash_types::Txid) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::ln::chan_utils::BuiltCommitmentTransaction {
			transaction: transaction_arg,
			txid: txid_arg,
		}) }
	}
	/// Serialize the BuiltCommitmentTransaction object into a byte array which can be read by BuiltCommitmentTransaction::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a BuiltCommitmentTransaction from a byte array, created by BuiltCommitmentTransaction::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::BuiltCommitmentTransaction as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The commitment transaction
	pub fn get_transaction(&self) -> bitcoin::transaction::Transaction {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).transaction;
		Clone::clone(inner_val)
	}
	/// The commitment transaction
	pub fn set_transaction(&self, val: bitcoin::transaction::Transaction) {
		self.inner.write().unwrap().transaction = val;
	}
	/// The txid for the commitment transaction.
	///
	/// This is provided as a performance optimization, instead of calling transaction.txid()
	/// multiple times.
	pub fn get_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).txid;
		Clone::clone(inner_val)
	}
	/// The txid for the commitment transaction.
	///
	/// This is provided as a performance optimization, instead of calling transaction.txid()
	/// multiple times.
	pub fn set_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().txid = val;
	}
	/// Creates a copy of this BuiltCommitmentTransaction: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Get the SIGHASH_ALL sighash value of the transaction.
	///
	/// This can be used to verify a signature.
	pub fn get_sighash_all(&self, funding_redeemscript: bitcoin::script::ScriptBuf, channel_value_satoshis: u64) -> bitcoin::secp256k1::Message {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_sighash_all(&funding_redeemscript, channel_value_satoshis);
		ret
	}
	/// Signs the counterparty's commitment transaction.
	pub fn sign_counterparty_commitment(&self, funding_key: bitcoin::secp256k1::SecretKey, funding_redeemscript: bitcoin::script::ScriptBuf, channel_value_satoshis: u64) -> bitcoin::secp256k1::ecdsa::Signature {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.sign_counterparty_commitment(&funding_key, &funding_redeemscript, channel_value_satoshis, &bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Signs the holder commitment transaction because we are about to broadcast it.
	pub fn sign_holder_commitment(&self, funding_key: bitcoin::secp256k1::SecretKey, funding_redeemscript: bitcoin::script::ScriptBuf, channel_value_satoshis: u64, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> bitcoin::secp256k1::ecdsa::Signature {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.sign_holder_commitment(&funding_key, &funding_redeemscript, channel_value_satoshis, &(Clone::clone(&*entropy_source)), &bitcoin::secp256k1::global::SECP256K1);
		ret
	}
}

/// This class tracks the per-transaction information needed to build a closing transaction and will
/// actually build it and sign.
///
/// This class can be used inside a signer implementation to generate a signature given the relevant
/// secret key.
#[derive(uniffi::Object)]
#[uniffi::export(Eq, Hash)]
pub struct ClosingTransaction {
	/// The underlying native Rust object, shared with the views borrowing from it: whatever
	/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under
	/// a live view
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::ln::chan_utils::ClosingTransaction>>,
}
impl core::cmp::PartialEq for ClosingTransaction {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&**self.inner.read().unwrap(), &**other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ClosingTransaction {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&**self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ClosingTransaction {
	/// Creates a copy of this ClosingTransaction: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&**self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(native_copy)) })
	}
	/// Construct an object of the class
	#[uniffi::constructor]
	pub fn new(to_holder_value_sat: u64, to_counterparty_value_sat: u64, to_holder_script: bitcoin::script::ScriptBuf, to_counterparty_script: bitcoin::script::ScriptBuf, funding_outpoint: bitcoin::transaction::OutPoint) -> Self {
		let mut ret = <lightning::ln::chan_utils::ClosingTransaction>::new(to_holder_value_sat, to_counterparty_value_sat, to_holder_script, to_counterparty_script, funding_outpoint);
		Self { inner: std::sync::RwLock::new(std::sync::Arc::new(ret)) }
	}
	/// The value to be sent to the holder, or zero if the output will be omitted
	pub fn to_holder_value_sat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_holder_value_sat();
		ret
	}
	/// The value to be sent to the counterparty, or zero if the output will be omitted
	pub fn to_counterparty_value_sat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_counterparty_value_sat();
		ret
	}
	/// The destination of the holder's output
	pub fn to_holder_script(&self) -> bitcoin::script::ScriptBuf {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_holder_script();
		ret.to_owned()
	}
	/// The destination of the counterparty's output
	pub fn to_counterparty_script(&self) -> bitcoin::script::ScriptBuf {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_counterparty_script();
		ret.to_owned()
	}
	/// Trust our pre-built transaction.
	///
	/// Applies a wrapper which allows access to the transaction.
	///
	/// This should only be used if you fully trust the builder of this object. It should not
	/// be used by an external signer - instead use the verify function.
	///
	/// The returned TrustedClosingTransaction is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn trust(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::TrustedClosingTransaction> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::ln::chan_utils::TrustedClosingTransactionLifetime>::try_new(view_owner, |view_this: &lightning::ln::chan_utils::ClosingTransaction| {
			let mut ret = view_this.trust();
			Ok::<_, core::convert::Infallible>((ret, ()))
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::ln::chan_utils::TrustedClosingTransaction { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }
	}
	/// Verify our pre-built transaction.
	///
	/// Applies a wrapper which allows access to the transaction.
	///
	/// An external validating signer must call this method before signing
	/// or using the built transaction.
	///
	/// The returned TrustedClosingTransaction is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn verify(&self, funding_outpoint: bitcoin::transaction::OutPoint) -> Result<std::sync::Arc<crate::lightning::ln::chan_utils::TrustedClosingTransaction>, crate::UnitError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::ln::chan_utils::TrustedClosingTransactionLifetime>::try_new(view_owner, |view_this: &lightning::ln::chan_utils::ClosingTransaction| {
			let mut ret = view_this.verify(funding_outpoint);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(()) => Err(Err(crate::UnitError::Unit)) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::ln::chan_utils::TrustedClosingTransaction { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
}

/// A wrapper on ClosingTransaction indicating that the built bitcoin
/// transaction is trusted.
///
/// See trust() and verify() functions on CommitmentTransaction.
///
/// This structure implements Deref.
///
/// This is a view of the ClosingTransaction whose method returned it, as that object was at the time:
/// later changes to the ClosingTransaction do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct TrustedClosingTransaction {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<TrustedClosingTransactionLifetime>>>,
}
/// Names the native TrustedClosingTransaction at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct TrustedClosingTransactionLifetime;
impl crate::GuardLifetime for TrustedClosingTransactionLifetime {
	type Guard<'a> = lightning::ln::chan_utils::TrustedClosingTransaction<'a>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::ln::chan_utils::TrustedClosingTransaction<'static>) -> &'s lightning::ln::chan_utils::TrustedClosingTransaction<'a> { guard }
}
#[uniffi::export]
impl TrustedClosingTransaction {
	/// The pre-built Bitcoin commitment transaction
	pub fn built_transaction(&self) -> bitcoin::transaction::Transaction {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.built_transaction();
		Clone::clone(ret)
	}
	/// Get the SIGHASH_ALL sighash value of the transaction.
	///
	/// This can be used to verify a signature.
	pub fn get_sighash_all(&self, funding_redeemscript: bitcoin::script::ScriptBuf, channel_value_satoshis: u64) -> bitcoin::secp256k1::Message {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.get_sighash_all(&funding_redeemscript, channel_value_satoshis);
		ret
	}
	/// Sign a transaction, either because we are counter-signing the counterparty's transaction or
	/// because we are about to broadcast a holder transaction.
	pub fn sign(&self, funding_key: bitcoin::secp256k1::SecretKey, funding_redeemscript: bitcoin::script::ScriptBuf, channel_value_satoshis: u64) -> bitcoin::secp256k1::ecdsa::Signature {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.sign(&funding_key, &funding_redeemscript, channel_value_satoshis, &bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Releases the native TrustedClosingTransaction and this view's share of the ClosingTransaction it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
	/// The `ClosingTransaction` which this TrustedClosingTransaction dereferences to (the native type's `Deref`
	/// implementation).
	///
	/// The returned value is a copy: changing it does not change this TrustedClosingTransaction.
	pub fn as_closing_transaction(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ClosingTransaction> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = <lightning::ln::chan_utils::TrustedClosingTransaction as core::ops::Deref>::deref(this_guard);
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ClosingTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
	}
	/// Trust our pre-built transaction.
	///
	/// Applies a wrapper which allows access to the transaction.
	///
	/// This should only be used if you fully trust the builder of this object. It should not
	/// be used by an external signer - instead use the verify function.
	///
	/// (A method of `ClosingTransaction`, which this TrustedClosingTransaction dereferences to.
	/// The returned TrustedClosingTransaction is a view of a copy of that ClosingTransaction
	/// as it is now: later changes to this object do not show through it.)
	pub fn trust(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::TrustedClosingTransaction> {
		let view_owner = {
			let this_guard_lock = self.inner.read().unwrap();
			let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
			let mut ret = <lightning::ln::chan_utils::TrustedClosingTransaction as core::ops::Deref>::deref(this_guard);
			std::sync::Arc::new(crate::lightning::ln::chan_utils::ClosingTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
		};
		crate::lightning::ln::chan_utils::ClosingTransaction::trust(&view_owner)
	}
	/// Verify our pre-built transaction.
	///
	/// Applies a wrapper which allows access to the transaction.
	///
	/// An external validating signer must call this method before signing
	/// or using the built transaction.
	///
	/// (A method of `ClosingTransaction`, which this TrustedClosingTransaction dereferences to.
	/// The returned TrustedClosingTransaction is a view of a copy of that ClosingTransaction
	/// as it is now: later changes to this object do not show through it.)
	pub fn verify(&self, funding_outpoint: bitcoin::transaction::OutPoint) -> Result<std::sync::Arc<crate::lightning::ln::chan_utils::TrustedClosingTransaction>, crate::UnitError> {
		let view_owner = {
			let this_guard_lock = self.inner.read().unwrap();
			let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
			let mut ret = <lightning::ln::chan_utils::TrustedClosingTransaction as core::ops::Deref>::deref(this_guard);
			std::sync::Arc::new(crate::lightning::ln::chan_utils::ClosingTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
		};
		crate::lightning::ln::chan_utils::ClosingTransaction::verify(&view_owner, funding_outpoint)
	}
	/// The value to be sent to the holder, or zero if the output will be omitted
	///
	/// (A method of `ClosingTransaction`, which this TrustedClosingTransaction dereferences to.)
	pub fn to_holder_value_sat(&self) -> u64 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.to_holder_value_sat();
		ret
	}
	/// The value to be sent to the counterparty, or zero if the output will be omitted
	///
	/// (A method of `ClosingTransaction`, which this TrustedClosingTransaction dereferences to.)
	pub fn to_counterparty_value_sat(&self) -> u64 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.to_counterparty_value_sat();
		ret
	}
	/// The destination of the holder's output
	///
	/// (A method of `ClosingTransaction`, which this TrustedClosingTransaction dereferences to.)
	pub fn to_holder_script(&self) -> bitcoin::script::ScriptBuf {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.to_holder_script();
		ret.to_owned()
	}
	/// The destination of the counterparty's output
	///
	/// (A method of `ClosingTransaction`, which this TrustedClosingTransaction dereferences to.)
	pub fn to_counterparty_script(&self) -> bitcoin::script::ScriptBuf {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedClosingTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.to_counterparty_script();
		ret.to_owned()
	}
}

/// This class tracks the per-transaction information needed to build a commitment transaction and will
/// actually build it and sign.  It is used for holder transactions that we sign only when needed
/// and for transactions we sign for the counterparty.
///
/// This class can be used inside a signer implementation to generate a signature given the relevant
/// secret key.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct CommitmentTransaction {
	/// The underlying native Rust object, shared with the views borrowing from it: whatever
	/// mutates this object replaces the value (`Arc::make_mut`) rather than changing it under
	/// a live view
	pub(crate) inner: std::sync::RwLock<std::sync::Arc<lightning::ln::chan_utils::CommitmentTransaction>>,
}
impl core::fmt::Debug for CommitmentTransaction {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&**self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for CommitmentTransaction {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&**self.inner.read().unwrap(), &**other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl CommitmentTransaction {
	/// Serialize the CommitmentTransaction object into a byte array which can be read by CommitmentTransaction::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&**self.inner.read().unwrap())
	}
	/// Read a CommitmentTransaction from a byte array, created by CommitmentTransaction::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::chan_utils::CommitmentTransaction as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(res)) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this CommitmentTransaction: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&**self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(std::sync::Arc::new(native_copy)) })
	}
	/// Constructs a new `CommitmentTransaction` from the list of HTLCs and the direct balances.
	///
	/// All HTLCs MUST be above the dust limit for the channel.
	/// The broadcaster and countersignatory amounts MUST be either 0 or above dust. If the amount
	/// is 0, the corresponding output will be omitted from the transaction.
	#[uniffi::constructor]
	pub fn new(commitment_number: u64, per_commitment_point: bitcoin::secp256k1::PublicKey, to_broadcaster_value_sat: u64, to_countersignatory_value_sat: u64, feerate_per_kw: u32, nondust_htlcs: Vec<std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>>, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters>) -> Self {
		let view_channel_parameters_lock = channel_parameters.inner.read().unwrap(); let view_channel_parameters = view_channel_parameters_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let mut ret = <lightning::ln::chan_utils::CommitmentTransaction>::new(commitment_number, &per_commitment_point, to_broadcaster_value_sat, to_countersignatory_value_sat, feerate_per_kw, nondust_htlcs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), view_channel_parameters, &bitcoin::secp256k1::global::SECP256K1);
		Self { inner: std::sync::RwLock::new(std::sync::Arc::new(ret)) }
	}
	/// Use non-zero fee anchors
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn with_non_zero_fee_anchors(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&**this_guard);
			let mut ret = this.with_non_zero_fee_anchors();
			*this_guard = std::sync::Arc::new(ret);
		}
		self
	}
	/// The backwards-counting commitment number
	pub fn commitment_number(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.commitment_number();
		ret
	}
	/// The per commitment point used by the broadcaster.
	pub fn per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.per_commitment_point();
		ret
	}
	/// The value to be sent to the broadcaster
	pub fn to_broadcaster_value_sat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_broadcaster_value_sat();
		ret
	}
	/// The value to be sent to the counterparty
	pub fn to_countersignatory_value_sat(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.to_countersignatory_value_sat();
		ret
	}
	/// The feerate paid per 1000-weight-unit we negotiated with our
	/// peer for this commitment transaction. Note that the actual
	/// feerate of the commitment transaction may be higher than the
	/// negotiated feerate.
	pub fn negotiated_feerate_per_kw(&self) -> u32 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.negotiated_feerate_per_kw();
		ret
	}
	/// The non-dust HTLCs (direction, amt, height expiration, hash, transaction output index)
	/// which were included in this commitment transaction in output order.
	/// The transaction index is always populated.
	///
	/// The returned value is a copy: changing it does not change this CommitmentTransaction.
	pub fn nondust_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.nondust_htlcs();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Trust our pre-built transaction and derived transaction creation public keys.
	///
	/// Applies a wrapper which allows access to these fields.
	///
	/// This should only be used if you fully trust the builder of this object.  It should not
	/// be used by an external signer - instead use the verify function.
	///
	/// The returned TrustedCommitmentTransaction is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn trust(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::TrustedCommitmentTransaction> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_res = crate::OwnedGuard::<crate::lightning::ln::chan_utils::TrustedCommitmentTransactionLifetime>::try_new(view_owner, |view_this: &lightning::ln::chan_utils::CommitmentTransaction| {
			let mut ret = view_this.trust();
			Ok::<_, core::convert::Infallible>((ret, ()))
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::ln::chan_utils::TrustedCommitmentTransaction { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} }
	}
	/// Verify our pre-built transaction and derived transaction creation public keys.
	///
	/// Applies a wrapper which allows access to these fields.
	///
	/// An external validating signer must call this method before signing
	/// or using the built transaction.
	///
	/// The returned TrustedCommitmentTransaction is a view of this object as it is now: later changes to this object
	/// do not show through it.
	pub fn verify(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters>) -> Result<std::sync::Arc<crate::lightning::ln::chan_utils::TrustedCommitmentTransaction>, crate::UnitError> {
		let view_owner = std::sync::Arc::clone(&*self.inner.read().unwrap());
		let view_channel_parameters_lock = channel_parameters.inner.read().unwrap(); let view_channel_parameters = view_channel_parameters_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let view_res = crate::OwnedGuard::<crate::lightning::ln::chan_utils::TrustedCommitmentTransactionLifetime>::try_new(view_owner, |view_this: &lightning::ln::chan_utils::CommitmentTransaction| {
			let mut ret = view_this.verify(view_channel_parameters, &bitcoin::secp256k1::global::SECP256K1);
			match ret { Ok(view_val) => Ok::<_, core::convert::Infallible>((view_val, ())).map_err(Ok), Err(()) => Err(Err(crate::UnitError::Unit)) }
		});
		let view_res = view_res.map(|(view_guard, view_extra)| (std::sync::Arc::new(crate::lightning::ln::chan_utils::TrustedCommitmentTransaction { inner: std::sync::RwLock::new(Some(view_guard)) }), view_extra));
		match view_res { Ok(view_ok) => Ok(Ok(view_ok)), Err(Ok(view_fail)) => Ok(Err(view_fail)), Err(Err(view_err)) => Err(view_err) }.map(|view_res| match view_res { Ok((view_obj, ())) => view_obj, Err(view_never) => match view_never {} })
	}
}

/// A wrapper on CommitmentTransaction indicating that the derived fields (the built bitcoin
/// transaction and the transaction creation keys) are trusted.
///
/// See trust() and verify() functions on CommitmentTransaction.
///
/// This structure implements Deref.
///
/// This is a view of the CommitmentTransaction whose method returned it, as that object was at the time:
/// later changes to the CommitmentTransaction do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct TrustedCommitmentTransaction {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<TrustedCommitmentTransactionLifetime>>>,
}
/// Names the native TrustedCommitmentTransaction at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct TrustedCommitmentTransactionLifetime;
impl crate::GuardLifetime for TrustedCommitmentTransactionLifetime {
	type Guard<'a> = lightning::ln::chan_utils::TrustedCommitmentTransaction<'a>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s lightning::ln::chan_utils::TrustedCommitmentTransaction<'static>) -> &'s lightning::ln::chan_utils::TrustedCommitmentTransaction<'a> { guard }
}
#[uniffi::export]
impl TrustedCommitmentTransaction {
	/// The transaction ID of the built Bitcoin transaction
	pub fn txid(&self) -> bitcoin::hash_types::Txid {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.txid();
		ret
	}
	/// The pre-built Bitcoin commitment transaction
	///
	/// The returned value is a copy: changing it does not change this TrustedCommitmentTransaction.
	pub fn built_transaction(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::BuiltCommitmentTransaction> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.built_transaction();
		std::sync::Arc::new(crate::lightning::ln::chan_utils::BuiltCommitmentTransaction { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// The pre-calculated transaction creation public keys.
	///
	/// The returned value is a copy: changing it does not change this TrustedCommitmentTransaction.
	pub fn keys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::TxCreationKeys> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.keys();
		std::sync::Arc::new(crate::lightning::ln::chan_utils::TxCreationKeys { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Should anchors be used.
	///
	/// The returned value is a copy: changing it does not change this TrustedCommitmentTransaction.
	pub fn channel_type_features(&self) -> std::sync::Arc<crate::lightning_types::features::ChannelTypeFeatures> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.channel_type_features();
		std::sync::Arc::new(crate::lightning_types::features::ChannelTypeFeatures { inner: std::sync::RwLock::new(Clone::clone(ret)) })
	}
	/// Get a signature for each HTLC which was included in the commitment transaction (ie for
	/// which HTLCOutputInCommitment::transaction_output_index.is_some()).
	///
	/// The returned Vec has one entry for each HTLC, and in the same order.
	///
	/// This function is only valid in the holder commitment context, it always uses EcdsaSighashType::All.
	pub fn get_htlc_sigs(&self, htlc_base_key: bitcoin::secp256k1::SecretKey, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters>, entropy_source: std::sync::Arc<crate::lightning::sign::AnyEntropySource>) -> Result<Vec<bitcoin::secp256k1::ecdsa::Signature>, crate::UnitError> {
		let view_channel_parameters_lock = channel_parameters.inner.read().unwrap(); let view_channel_parameters = view_channel_parameters_lock.as_ref().expect("DirectedChannelTransactionParameters was freed and can no longer be used").get();
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.get_htlc_sigs(&htlc_base_key, view_channel_parameters, &(Clone::clone(&*entropy_source)), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| inner_ret).collect()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns the index of the revokeable output, i.e. the `to_local` output sending funds to
	/// the broadcaster, in the built transaction, if any exists.
	///
	/// There are two cases where this may return `None`:
	/// - The balance of the revokeable output is below the dust limit (only found on commitments
	/// early in the channel's lifetime, i.e. before the channel reserve is met).
	/// - This commitment was created before LDK 0.0.117. In this case, the
	/// commitment transaction previously didn't contain enough information to locate the
	/// revokeable output.
	pub fn revokeable_output_index(&self) -> Option<u64> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.revokeable_output_index();
		ret.map(|inner_ret| inner_ret as u64)
	}
	/// Helper method to build an unsigned justice transaction spending the revokeable
	/// `to_local` output to a destination script. Fee estimation accounts for the expected
	/// revocation witness data that will be added when signed.
	///
	/// This method will error if the given fee rate results in a fee greater than the value
	/// of the output being spent, or if there exists no revokeable `to_local` output on this
	/// commitment transaction. See [`Self::revokeable_output_index`] for more details.
	///
	/// The built transaction will allow fee bumping with RBF, and this method takes
	/// `feerate_per_kw` as an input such that multiple copies of a justice transaction at different
	/// fee rates may be built.
	pub fn build_to_local_justice_tx(&self, feerate_per_kw: u64, destination_script: bitcoin::script::ScriptBuf) -> Result<bitcoin::transaction::Transaction, crate::UnitError> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.build_to_local_justice_tx(feerate_per_kw, destination_script);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Releases the native TrustedCommitmentTransaction and this view's share of the CommitmentTransaction it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
	/// The `CommitmentTransaction` which this TrustedCommitmentTransaction dereferences to (the native type's `Deref`
	/// implementation).
	///
	/// The returned value is a copy: changing it does not change this TrustedCommitmentTransaction.
	pub fn as_commitment_transaction(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = <lightning::ln::chan_utils::TrustedCommitmentTransaction as core::ops::Deref>::deref(this_guard);
		std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
	}
	/// The backwards-counting commitment number
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.)
	pub fn commitment_number(&self) -> u64 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.commitment_number();
		ret
	}
	/// The per commitment point used by the broadcaster.
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.)
	pub fn per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.per_commitment_point();
		ret
	}
	/// The value to be sent to the broadcaster
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.)
	pub fn to_broadcaster_value_sat(&self) -> u64 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.to_broadcaster_value_sat();
		ret
	}
	/// The value to be sent to the counterparty
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.)
	pub fn to_countersignatory_value_sat(&self) -> u64 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.to_countersignatory_value_sat();
		ret
	}
	/// The feerate paid per 1000-weight-unit we negotiated with our
	/// peer for this commitment transaction. Note that the actual
	/// feerate of the commitment transaction may be higher than the
	/// negotiated feerate.
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.)
	pub fn negotiated_feerate_per_kw(&self) -> u32 {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.negotiated_feerate_per_kw();
		ret
	}
	/// The non-dust HTLCs (direction, amt, height expiration, hash, transaction output index)
	/// which were included in this commitment transaction in output order.
	/// The transaction index is always populated.
	///
	/// The returned value is a copy: changing it does not change this TrustedCommitmentTransaction.
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.)
	pub fn nondust_htlcs(&self) -> Vec<std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		let mut ret = this_guard.nondust_htlcs();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Trust our pre-built transaction and derived transaction creation public keys.
	///
	/// Applies a wrapper which allows access to these fields.
	///
	/// This should only be used if you fully trust the builder of this object.  It should not
	/// be used by an external signer - instead use the verify function.
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.
	/// The returned TrustedCommitmentTransaction is a view of a copy of that CommitmentTransaction
	/// as it is now: later changes to this object do not show through it.)
	pub fn trust(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::TrustedCommitmentTransaction> {
		let view_owner = {
			let this_guard_lock = self.inner.read().unwrap();
			let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
			let mut ret = <lightning::ln::chan_utils::TrustedCommitmentTransaction as core::ops::Deref>::deref(this_guard);
			std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
		};
		crate::lightning::ln::chan_utils::CommitmentTransaction::trust(&view_owner)
	}
	/// Verify our pre-built transaction and derived transaction creation public keys.
	///
	/// Applies a wrapper which allows access to these fields.
	///
	/// An external validating signer must call this method before signing
	/// or using the built transaction.
	///
	/// (A method of `CommitmentTransaction`, which this TrustedCommitmentTransaction dereferences to.
	/// The returned TrustedCommitmentTransaction is a view of a copy of that CommitmentTransaction
	/// as it is now: later changes to this object do not show through it.)
	pub fn verify(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::DirectedChannelTransactionParameters>) -> Result<std::sync::Arc<crate::lightning::ln::chan_utils::TrustedCommitmentTransaction>, crate::UnitError> {
		let view_owner = {
			let this_guard_lock = self.inner.read().unwrap();
			let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
			let mut ret = <lightning::ln::chan_utils::TrustedCommitmentTransaction as core::ops::Deref>::deref(this_guard);
			std::sync::Arc::new(crate::lightning::ln::chan_utils::CommitmentTransaction { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(ret))) })
		};
		crate::lightning::ln::chan_utils::CommitmentTransaction::verify(&view_owner, channel_parameters)
	}
	/// Serialize the CommitmentTransaction this TrustedCommitmentTransaction dereferences to into a byte array, exactly as
	/// CommitmentTransaction::write does
	pub fn write(&self) -> Vec<u8> {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("TrustedCommitmentTransaction was freed and can no longer be used").get();
		lightning::util::ser::Writeable::encode(<lightning::ln::chan_utils::TrustedCommitmentTransaction as core::ops::Deref>::deref(this_guard))
	}
}

/// Commitment transaction numbers which appear in the transactions themselves are XOR'd with a
/// shared secret first. This prevents on-chain observers from discovering how many commitment
/// transactions occurred in a channel before it was closed.
///
/// This function gets the shared secret from relevant channel public keys and can be used to
/// \"decrypt\" the commitment transaction number given a commitment transaction on-chain.
#[uniffi::export]
pub fn get_commitment_transaction_number_obscure_factor(broadcaster_payment_basepoint: bitcoin::secp256k1::PublicKey, countersignatory_payment_basepoint: bitcoin::secp256k1::PublicKey, outbound_from_broadcaster: bool) -> u64 {
	let mut ret = lightning::ln::chan_utils::get_commitment_transaction_number_obscure_factor(&broadcaster_payment_basepoint, &countersignatory_payment_basepoint, outbound_from_broadcaster);
	ret
}

/// The weight of a BIP141 witnessScript for a BOLT3's \"offered HTLC output\" on a commitment transaction, non-anchor and p2a anchor variant.
///
/// (The native constant `lightning::ln::chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn offered_htlc_script_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT;
	ret as u64
}

/// The weight of a BIP141 witnessScript for a BOLT3's \"offered HTLC output\" on a commitment transaction, keyed anchor variant.
///
/// (The native constant `lightning::ln::chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT_KEYED_ANCHORS`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn offered_htlc_script_weight_keyed_anchors() -> u64 {
	let mut ret = lightning::ln::chan_utils::OFFERED_HTLC_SCRIPT_WEIGHT_KEYED_ANCHORS;
	ret as u64
}

/// The weight of a BIP141 witnessScript for a BOLT3's \"received HTLC output\" can vary in function of its CLTV argument value.
/// We define a range that encompasses both its non-anchors and anchors variants.
/// This is the maximum post-anchor value.
///
/// (The native constant `lightning::ln::chan_utils::MAX_ACCEPTED_HTLC_SCRIPT_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_accepted_htlc_script_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::MAX_ACCEPTED_HTLC_SCRIPT_WEIGHT;
	ret as u64
}

/// The upper bound weight of an anchor input.
///
/// (The native constant `lightning::ln::chan_utils::ANCHOR_INPUT_WITNESS_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn anchor_input_witness_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::ANCHOR_INPUT_WITNESS_WEIGHT;
	ret
}

/// The weight of an empty witness; used to spend a P2A output.
///
/// (The native constant `lightning::ln::chan_utils::EMPTY_WITNESS_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn empty_witness_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::EMPTY_WITNESS_WEIGHT;
	ret
}

/// The maximum value of a P2A anchor.
///
/// (The native constant `lightning::ln::chan_utils::P2A_MAX_VALUE`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn p2a_max_value() -> u64 {
	let mut ret = lightning::ln::chan_utils::P2A_MAX_VALUE;
	ret
}

/// The maximum weight of a TRUC transaction, see BIP431.
///
/// (The native constant `lightning::ln::chan_utils::TRUC_MAX_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn truc_max_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::TRUC_MAX_WEIGHT;
	ret
}

/// The maximum weight of a TRUC transaction with an unconfirmed TRUC ancestor, see BIP431.
///
/// (The native constant `lightning::ln::chan_utils::TRUC_CHILD_MAX_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn truc_child_max_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::TRUC_CHILD_MAX_WEIGHT;
	ret
}

/// The upper bound weight of an HTLC timeout input from a commitment transaction with keyed anchor outputs.
///
/// (The native constant `lightning::ln::chan_utils::HTLC_TIMEOUT_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn htlc_timeout_input_keyed_anchor_witness_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::HTLC_TIMEOUT_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT;
	ret
}

/// The upper bound weight of an HTLC timeout input from a commitment transaction with a p2a anchor output.
/// Note the corresponding outputs no longer have the 1 CSV lock.
///
/// (The native constant `lightning::ln::chan_utils::HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn htlc_timeout_input_p2a_anchor_witness_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT;
	ret
}

/// The upper bound weight of an HTLC success input from a commitment transaction with keyed anchor outputs.
///
/// (The native constant `lightning::ln::chan_utils::HTLC_SUCCESS_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn htlc_success_input_keyed_anchor_witness_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::HTLC_SUCCESS_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT;
	ret
}

/// The upper bound weight of an HTLC success input from a commitment transaction with a p2a anchor output.
/// Note the corresponding outputs no longer have the 1 CSV lock.
///
/// (The native constant `lightning::ln::chan_utils::HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn htlc_success_input_p2a_anchor_witness_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT;
	ret
}

/// The weight of a funding transaction input (2-of-2 P2WSH).
///
/// Unlike in the [spec], 72 WU is used for the max signature size since 73 WU signatures are
/// non-standard.
///
/// Note: If you have the `grind_signatures` feature enabled, this will be at least 1 byte
/// shorter.
///
/// [spec]: https://github.com/lightning/bolts/blob/master/03-transactions.md#expected-weight-of-the-commitment-transaction
///
/// (The native constant `lightning::ln::chan_utils::FUNDING_TRANSACTION_WITNESS_WEIGHT`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn funding_transaction_witness_weight() -> u64 {
	let mut ret = lightning::ln::chan_utils::FUNDING_TRANSACTION_WITNESS_WEIGHT;
	ret
}

/// The maximum length of a script returned by get_revokeable_redeemscript.
///
/// (The native constant `lightning::ln::chan_utils::REVOKEABLE_REDEEMSCRIPT_MAX_LENGTH`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn revokeable_redeemscript_max_length() -> u64 {
	let mut ret = lightning::ln::chan_utils::REVOKEABLE_REDEEMSCRIPT_MAX_LENGTH;
	ret as u64
}
