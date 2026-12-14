// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for wallet integration with LDK.

/// An input that must be included in a transaction when performing coin selection through
/// [`CoinSelectionSource::select_confirmed_utxos`]. It is guaranteed to be a SegWit input, so it
/// must have an empty [`TxIn::script_sig`] when spent.
///
/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Input {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::wallet_utils::Input>,
}
impl core::fmt::Debug for Input {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Input {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Input {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Input {
	/// Constructs a new Input given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: bitcoin::transaction::OutPoint, previous_utxo_arg: bitcoin::transaction::TxOut, satisfaction_weight_arg: u64) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::wallet_utils::Input {
			outpoint: outpoint_arg,
			previous_utxo: previous_utxo_arg,
			satisfaction_weight: satisfaction_weight_arg,
		}) }
	}
	/// The unique identifier of the input.
	pub fn get_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outpoint;
		Clone::clone(inner_val)
	}
	/// The unique identifier of the input.
	pub fn set_outpoint(&self, val: bitcoin::transaction::OutPoint) {
		self.inner.write().unwrap().outpoint = val;
	}
	/// The UTXO being spent by the input.
	pub fn get_previous_utxo(&self) -> bitcoin::transaction::TxOut {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).previous_utxo;
		Clone::clone(inner_val)
	}
	/// The UTXO being spent by the input.
	pub fn set_previous_utxo(&self, val: bitcoin::transaction::TxOut) {
		self.inner.write().unwrap().previous_utxo = val;
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and
	/// [`TxIn::witness`], each with their lengths included, required to satisfy the output's
	/// script.
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	pub fn get_satisfaction_weight(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).satisfaction_weight;
		*inner_val
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and
	/// [`TxIn::witness`], each with their lengths included, required to satisfy the output's
	/// script.
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	pub fn set_satisfaction_weight(&self, val: u64) {
		self.inner.write().unwrap().satisfaction_weight = val;
	}
	/// Creates a copy of this Input: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An unspent transaction output that is available to spend resulting from a successful
/// [`CoinSelection`] attempt.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct Utxo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::wallet_utils::Utxo>,
}
impl core::fmt::Debug for Utxo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for Utxo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for Utxo {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl Utxo {
	/// Constructs a new Utxo given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: bitcoin::transaction::OutPoint, output_arg: bitcoin::transaction::TxOut, satisfaction_weight_arg: u64, sequence_arg: bitcoin::Sequence) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::wallet_utils::Utxo {
			outpoint: outpoint_arg,
			output: output_arg,
			satisfaction_weight: satisfaction_weight_arg,
			sequence: sequence_arg,
		}) }
	}
	/// Serialize the Utxo object into a byte array which can be read by Utxo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a Utxo from a byte array, created by Utxo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::util::wallet_utils::Utxo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The unique identifier of the output.
	pub fn get_outpoint(&self) -> bitcoin::transaction::OutPoint {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outpoint;
		Clone::clone(inner_val)
	}
	/// The unique identifier of the output.
	pub fn set_outpoint(&self, val: bitcoin::transaction::OutPoint) {
		self.inner.write().unwrap().outpoint = val;
	}
	/// The output to spend.
	pub fn get_output(&self) -> bitcoin::transaction::TxOut {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).output;
		Clone::clone(inner_val)
	}
	/// The output to spend.
	pub fn set_output(&self, val: bitcoin::transaction::TxOut) {
		self.inner.write().unwrap().output = val;
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and [`TxIn::witness`], each
	/// with their lengths included, required to satisfy the output's script. The weight consumed by
	/// the input's `script_sig` must account for [`WITNESS_SCALE_FACTOR`].
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	pub fn get_satisfaction_weight(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).satisfaction_weight;
		*inner_val
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and [`TxIn::witness`], each
	/// with their lengths included, required to satisfy the output's script. The weight consumed by
	/// the input's `script_sig` must account for [`WITNESS_SCALE_FACTOR`].
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	pub fn set_satisfaction_weight(&self, val: u64) {
		self.inner.write().unwrap().satisfaction_weight = val;
	}
	/// The sequence number to use in the [`TxIn`] when spending the UTXO.
	///
	/// [`TxIn`]: bitcoin::TxIn
	pub fn get_sequence(&self) -> bitcoin::Sequence {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).sequence;
		Clone::clone(inner_val)
	}
	/// The sequence number to use in the [`TxIn`] when spending the UTXO.
	///
	/// [`TxIn`]: bitcoin::TxIn
	pub fn set_sequence(&self, val: bitcoin::Sequence) {
		self.inner.write().unwrap().sequence = val;
	}
	/// Creates a copy of this Utxo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns a `Utxo` with the `satisfaction_weight` estimate for a legacy P2PKH output.
	#[uniffi::constructor]
	pub fn new_p2pkh(outpoint: bitcoin::transaction::OutPoint, value: crate::custom_types::SatAmount, pubkey_hash: bitcoin::PubkeyHash) -> Self {
		let mut ret = <lightning::util::wallet_utils::Utxo>::new_p2pkh(outpoint, value, &pubkey_hash);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns a `Utxo` with the `satisfaction_weight` estimate for a P2WPKH nested in P2SH output.
	#[uniffi::constructor]
	pub fn new_nested_p2wpkh(outpoint: bitcoin::transaction::OutPoint, value: crate::custom_types::SatAmount, pubkey_hash: bitcoin::WPubkeyHash) -> Self {
		let mut ret = <lightning::util::wallet_utils::Utxo>::new_nested_p2wpkh(outpoint, value, &pubkey_hash);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns a `Utxo` with the `satisfaction_weight` estimate for a SegWit v0 P2WPKH output.
	#[uniffi::constructor]
	pub fn new_v0_p2wpkh(outpoint: bitcoin::transaction::OutPoint, value: crate::custom_types::SatAmount, pubkey_hash: bitcoin::WPubkeyHash) -> Self {
		let mut ret = <lightning::util::wallet_utils::Utxo>::new_v0_p2wpkh(outpoint, value, &pubkey_hash);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Returns a `Utxo` with the `satisfaction_weight` estimate for a keypath spend of a SegWit v1 P2TR output.
	#[uniffi::constructor]
	pub fn new_v1_p2tr(outpoint: bitcoin::transaction::OutPoint, value: crate::custom_types::SatAmount, tweaked_public_key: bitcoin::key::TweakedPublicKey) -> Self {
		let mut ret = <lightning::util::wallet_utils::Utxo>::new_v1_p2tr(outpoint, value, tweaked_public_key);
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// An unspent transaction output with at least one confirmation.
///
/// Can be used as an input to contribute to a channel's funding transaction either when using the
/// v2 channel establishment protocol or when splicing.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct ConfirmedUtxo {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::wallet_utils::ConfirmedUtxo>,
}
impl core::fmt::Debug for ConfirmedUtxo {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ConfirmedUtxo {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for ConfirmedUtxo {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl ConfirmedUtxo {
	/// Serialize the ConfirmedUtxo object into a byte array which can be read by ConfirmedUtxo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ConfirmedUtxo from a byte array, created by ConfirmedUtxo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::util::wallet_utils::ConfirmedUtxo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this ConfirmedUtxo: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates an input spending a P2WPKH output from the given `prevtx` at index `vout`.
	///
	/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
	/// by [`set_sequence`].
	///
	/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
	///
	/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
	/// [`set_sequence`]: Self::set_sequence
	#[uniffi::constructor]
	pub fn new_p2wpkh(prevtx: bitcoin::transaction::Transaction, vout: u32) -> Result<Self, crate::UnitError> {
		let mut ret = <lightning::util::wallet_utils::ConfirmedUtxo>::new_p2wpkh(prevtx, vout);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Creates an input spending a P2WSH output from the given `prevtx` at index `vout`.
	///
	/// Requires passing the weight of witness needed to satisfy the output's script.
	///
	/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
	/// by [`set_sequence`].
	///
	/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
	///
	/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
	/// [`set_sequence`]: Self::set_sequence
	#[uniffi::constructor]
	pub fn new_p2wsh(prevtx: bitcoin::transaction::Transaction, vout: u32, witness_weight: bitcoin::Weight) -> Result<Self, crate::UnitError> {
		let mut ret = <lightning::util::wallet_utils::ConfirmedUtxo>::new_p2wsh(prevtx, vout, witness_weight);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Creates an input spending a P2TR output from the given `prevtx` at index `vout`.
	///
	/// This is meant for inputs spending a taproot output using the key path. See
	/// [`new_p2tr_script_spend`] for when spending using a script path.
	///
	/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
	/// by [`set_sequence`].
	///
	/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
	///
	/// [`new_p2tr_script_spend`]: Self::new_p2tr_script_spend
	///
	/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
	/// [`set_sequence`]: Self::set_sequence
	#[uniffi::constructor]
	pub fn new_p2tr_key_spend(prevtx: bitcoin::transaction::Transaction, vout: u32) -> Result<Self, crate::UnitError> {
		let mut ret = <lightning::util::wallet_utils::ConfirmedUtxo>::new_p2tr_key_spend(prevtx, vout);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Creates an input spending a P2TR output from the given `prevtx` at index `vout`.
	///
	/// Requires passing the weight of witness needed to satisfy a script path of the taproot
	/// output. See [`new_p2tr_key_spend`] for when spending using the key path.
	///
	/// Uses [`Sequence::ENABLE_RBF_NO_LOCKTIME`] as the [`TxIn::sequence`], which can be overridden
	/// by [`set_sequence`].
	///
	/// Returns `Err` if no such output exists in `prevtx` at index `vout`.
	///
	/// [`new_p2tr_key_spend`]: Self::new_p2tr_key_spend
	///
	/// [`TxIn::sequence`]: bitcoin::TxIn::sequence
	/// [`set_sequence`]: Self::set_sequence
	#[uniffi::constructor]
	pub fn new_p2tr_script_spend(prevtx: bitcoin::transaction::Transaction, vout: u32, witness_weight: bitcoin::Weight) -> Result<Self, crate::UnitError> {
		let mut ret = <lightning::util::wallet_utils::ConfirmedUtxo>::new_p2tr_script_spend(prevtx, vout, witness_weight);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// The outpoint of the UTXO being spent.
	pub fn outpoint(&self) -> bitcoin::transaction::OutPoint {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.outpoint();
		ret
	}
	/// The unspent output.
	pub fn output(&self) -> bitcoin::transaction::TxOut {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.output();
		Clone::clone(ret)
	}
	/// The sequence number to use in the [`TxIn`].
	///
	/// [`TxIn`]: bitcoin::TxIn
	pub fn sequence(&self) -> bitcoin::Sequence {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.sequence();
		ret
	}
	/// Sets the sequence number to use in the [`TxIn`].
	///
	/// [`TxIn`]: bitcoin::TxIn
	pub fn set_sequence(&self, sequence: bitcoin::Sequence) {
		let mut this_lock = self.inner.write().unwrap();
		let mut ret = this_lock.set_sequence(sequence);
		ret
	}
	/// Converts the [`ConfirmedUtxo`] into a [`Utxo`].
	pub fn into_utxo(&self) -> std::sync::Arc<crate::lightning::util::wallet_utils::Utxo> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_utxo();
		std::sync::Arc::new(crate::lightning::util::wallet_utils::Utxo { inner: std::sync::RwLock::new(ret) })
	}
	/// Converts the [`ConfirmedUtxo`] into a [`TxOut`].
	pub fn into_output(&self) -> bitcoin::transaction::TxOut {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_output();
		ret
	}
}

/// The result of a successful coin selection attempt for a transaction requiring additional UTXOs
/// to cover its fees.
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct CoinSelection {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::wallet_utils::CoinSelection>,
}
impl core::fmt::Debug for CoinSelection {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl CoinSelection {
	/// Constructs a new CoinSelection given each field
	#[uniffi::constructor]
	pub fn new(confirmed_utxos_arg: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>>, change_output_arg: Option<bitcoin::transaction::TxOut>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::wallet_utils::CoinSelection {
			confirmed_utxos: confirmed_utxos_arg.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
			change_output: change_output_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// The set of UTXOs (with at least 1 confirmation) to spend and use within a transaction
	/// requiring additional fees.
	///
	/// The returned value is a copy: changing it does not change this CoinSelection. To change this
	/// CoinSelection, pass the changed value to `set_confirmed_utxos`.
	pub fn get_confirmed_utxos(&self) -> Vec<std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).confirmed_utxos;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// The set of UTXOs (with at least 1 confirmation) to spend and use within a transaction
	/// requiring additional fees.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this CoinSelection.
	pub fn set_confirmed_utxos(&self, val: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>>) {
		self.inner.write().unwrap().confirmed_utxos = val.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect();
	}
	/// An additional output tracking whether any change remained after coin selection. This output
	/// should always have a value above dust for its given `script_pubkey`. It should not be
	/// spent until the transaction it belongs to confirms to ensure mempool descendant limits are
	/// not met. This implies no other party should be able to spend it except us.
	pub fn get_change_output(&self) -> Option<bitcoin::transaction::TxOut> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).change_output;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// An additional output tracking whether any change remained after coin selection. This output
	/// should always have a value above dust for its given `script_pubkey`. It should not be
	/// spent until the transaction it belongs to confirms to ensure mempool descendant limits are
	/// not met. This implies no other party should be able to spend it except us.
	pub fn set_change_output(&self, val: Option<bitcoin::transaction::TxOut>) {
		self.inner.write().unwrap().change_output = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this CoinSelection: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// An alternative to [`CoinSelectionSourceSync`] that can be implemented and used along
/// [`WalletSync`] to provide a default implementation to [`CoinSelectionSourceSync`].
///
/// For an asynchronous version of this trait, see [`WalletSource`].
///
/// (This is the interface implementations of WalletSourceSync written against these bindings implement. An
/// implementation is wrapped in an [`AnyWalletSourceSync`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyWalletSourceSync`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait WalletSourceSync: Send + Sync {
	/// Returns all UTXOs, with at least 1 confirmation each, that are available to spend.
	fn list_confirmed_utxos(&self) -> Result<Vec<std::sync::Arc<crate::lightning::util::wallet_utils::Utxo>>, crate::UnitError>;
	/// Returns the previous transaction containing the UTXO referenced by the outpoint.
	fn get_prevtx(&self, outpoint: bitcoin::transaction::OutPoint) -> Result<bitcoin::transaction::Transaction, crate::UnitError>;
	/// Returns a script to use for change above dust resulting from a successful coin selection
	/// attempt.
	fn get_change_script(&self) -> Result<bitcoin::script::ScriptBuf, crate::UnitError>;
	/// Signs and provides the full [`TxIn::script_sig`] and [`TxIn::witness`] for all inputs within
	/// the transaction known to the wallet (i.e., any provided via
	/// [`WalletSource::list_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of WalletSourceSync, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct WalletSourceSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn WalletSourceSync>,
}
impl lightning::util::wallet_utils::WalletSourceSync for WalletSourceSyncAdapter {
	fn list_confirmed_utxos(&self) -> Result<Vec<lightning::util::wallet_utils::Utxo>, ()> {
		let mut ret = self.inner.list_confirmed_utxos();
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect()),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn get_prevtx(&self, outpoint: bitcoin::transaction::OutPoint) -> Result<bitcoin::transaction::Transaction, ()> {
		let mut ret = self.inner.get_prevtx(outpoint);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn get_change_script(&self) -> Result<bitcoin::script::ScriptBuf, ()> {
		let mut ret = self.inner.get_change_script();
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, ()> {
		let mut ret = self.inner.sign_psbt(psbt);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of WalletSourceSync an [`AnyWalletSourceSync`] holds: a (possibly foreign-language) implementation
/// of the [`WalletSourceSync`] trait, called through its adapter.
/// This is what native code generic over a WalletSourceSync is instantiated with (through the [`AnyWalletSourceSync`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum WalletSourceSyncImpl {
	/// A (possibly foreign-language) implementation of [`WalletSourceSync`]
	Foreign(WalletSourceSyncAdapter),
}
impl lightning::util::wallet_utils::WalletSourceSync for WalletSourceSyncImpl {
	#[inline]
	fn list_confirmed_utxos(&self) -> Result<Vec<lightning::util::wallet_utils::Utxo>, ()> {
		match self {
			WalletSourceSyncImpl::Foreign(this_impl) => lightning::util::wallet_utils::WalletSourceSync::list_confirmed_utxos(this_impl),
		}
	}
	#[inline]
	fn get_prevtx(&self, outpoint: bitcoin::transaction::OutPoint) -> Result<bitcoin::transaction::Transaction, ()> {
		match self {
			WalletSourceSyncImpl::Foreign(this_impl) => lightning::util::wallet_utils::WalletSourceSync::get_prevtx(this_impl, outpoint),
		}
	}
	#[inline]
	fn get_change_script(&self) -> Result<bitcoin::script::ScriptBuf, ()> {
		match self {
			WalletSourceSyncImpl::Foreign(this_impl) => lightning::util::wallet_utils::WalletSourceSync::get_change_script(this_impl),
		}
	}
	#[inline]
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, ()> {
		match self {
			WalletSourceSyncImpl::Foreign(this_impl) => lightning::util::wallet_utils::WalletSourceSync::sign_psbt(this_impl, psbt),
		}
	}
}

/// Some implementation of WalletSourceSync: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`WalletSourceSync`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyWalletSourceSync` keeps the implementation it holds alive, and so does whatever it is
/// passed to, for as long as that holds it: the application may release the `AnyWalletSourceSync`
/// itself right after passing it on. An implementation must not store an `AnyWalletSourceSync` of
/// itself, nor anything else which holds it - directly or through other objects: neither would ever
/// be freed. Make the `AnyWalletSourceSync` where it is passed instead. An implementation which
/// needs an object it was given to holds a weak reference (of its language) to the very object the
/// application keeps, or releases its reference at shutdown. See "Object lifetimes and reference
/// cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyWalletSourceSync {
	/// The implementation held
	pub(crate) inner: WalletSourceSyncImpl,
}
impl core::ops::Deref for AnyWalletSourceSync {
	type Target = WalletSourceSyncImpl;
	fn deref(&self) -> &WalletSourceSyncImpl { &self.inner }
}
impl lightning::util::wallet_utils::WalletSourceSync for AnyWalletSourceSync {
	#[inline]
	fn list_confirmed_utxos(&self) -> Result<Vec<lightning::util::wallet_utils::Utxo>, ()> {
		lightning::util::wallet_utils::WalletSourceSync::list_confirmed_utxos(&self.inner)
	}
	#[inline]
	fn get_prevtx(&self, outpoint: bitcoin::transaction::OutPoint) -> Result<bitcoin::transaction::Transaction, ()> {
		lightning::util::wallet_utils::WalletSourceSync::get_prevtx(&self.inner, outpoint)
	}
	#[inline]
	fn get_change_script(&self) -> Result<bitcoin::script::ScriptBuf, ()> {
		lightning::util::wallet_utils::WalletSourceSync::get_change_script(&self.inner)
	}
	#[inline]
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, ()> {
		lightning::util::wallet_utils::WalletSourceSync::sign_psbt(&self.inner, psbt)
	}
}
#[uniffi::export]
impl AnyWalletSourceSync {
	/// Wraps an implementation of the [`WalletSourceSync`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyWalletSourceSync` keeps `implementation` alive, and so does whatever it is
	/// passed to, for as long as that holds it. Do not store it in `implementation` itself, which would
	/// then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn WalletSourceSync>) -> Self {
		Self { inner: WalletSourceSyncImpl::Foreign(WalletSourceSyncAdapter { inner: implementation }) }
	}
	/// Returns all UTXOs, with at least 1 confirmation each, that are available to spend.
	pub fn list_confirmed_utxos(&self) -> Result<Vec<std::sync::Arc<crate::lightning::util::wallet_utils::Utxo>>, crate::UnitError> {
		let mut ret = lightning::util::wallet_utils::WalletSourceSync::list_confirmed_utxos(&self.inner);
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::util::wallet_utils::Utxo { inner: std::sync::RwLock::new(inner_ret) })).collect()),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns the previous transaction containing the UTXO referenced by the outpoint.
	pub fn get_prevtx(&self, outpoint: bitcoin::transaction::OutPoint) -> Result<bitcoin::transaction::Transaction, crate::UnitError> {
		let mut ret = lightning::util::wallet_utils::WalletSourceSync::get_prevtx(&self.inner, outpoint);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Returns a script to use for change above dust resulting from a successful coin selection
	/// attempt.
	pub fn get_change_script(&self) -> Result<bitcoin::script::ScriptBuf, crate::UnitError> {
		let mut ret = lightning::util::wallet_utils::WalletSourceSync::get_change_script(&self.inner);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Signs and provides the full [`TxIn::script_sig`] and [`TxIn::witness`] for all inputs within
	/// the transaction known to the wallet (i.e., any provided via
	/// [`WalletSource::list_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	pub fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, crate::UnitError> {
		let mut ret = lightning::util::wallet_utils::WalletSourceSync::sign_psbt(&self.inner, psbt);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

/// A wrapper over [`WalletSourceSync`] that implements [`CoinSelectionSourceSync`] by preferring
/// UTXOs that would avoid conflicting double spends. If not enough UTXOs are available to do so,
/// conflicting double spends may happen.
///
/// For an asynchronous version of this wrapper, see [`Wallet`].
///
/// A WalletSync keeps the trait implementations it is given alive for as long as it holds them. An
/// implementation given to a WalletSync must not, in turn, keep that WalletSync alive - directly or
/// through other objects: neither would ever be freed. An implementation which needs the WalletSync
/// holds a weak reference (of its language) to the very object the application keeps, or releases
/// its reference at shutdown. See "Object lifetimes and reference cycles" in the documentation of
/// these bindings.
#[derive(uniffi::Object)]
pub struct WalletSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::util::wallet_utils::WalletSync<crate::lightning::util::wallet_utils::AnyWalletSourceSync, crate::lightning::util::logger::AnyLogger>>,
}
#[uniffi::export]
impl WalletSync {
	/// Constructs a new [`WalletSync`] instance.
	///
	/// The returned WalletSync keeps the implementations passed as `source` and `logger` alive for as
	/// long as it holds them.
	#[uniffi::constructor]
	pub fn new(source: std::sync::Arc<crate::lightning::util::wallet_utils::AnyWalletSourceSync>, logger: std::sync::Arc<crate::lightning::util::logger::AnyLogger>) -> Self {
		let mut ret = <lightning::util::wallet_utils::WalletSync<crate::lightning::util::wallet_utils::AnyWalletSourceSync, crate::lightning::util::logger::AnyLogger>>::new(Clone::clone(&*source), Clone::clone(&*logger));
		Self { inner: std::sync::Arc::new(ret) }
	}
}

#[uniffi::export]
impl WalletSync {
	/// This WalletSync as an implementation of CoinSelectionSourceSync (its native implementation of the trait): an
	/// [`AnyCoinSelectionSourceSync`] holding this object, usable wherever one is expected. Calls made through it
	/// (by native code it was given to, or through its own methods) reach this object directly.
	pub fn as_coin_selection_source_sync(self: std::sync::Arc<Self>) -> std::sync::Arc<crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync> {
		std::sync::Arc::new(crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync { inner: crate::lightning::util::wallet_utils::CoinSelectionSourceSyncImpl::WalletSync(self) })
	}
}

/// An abstraction over a bitcoin wallet that can perform coin selection over a set of UTXOs and can
/// sign for them. The coin selection method aims to mimic Bitcoin Core's `fundrawtransaction` RPC,
/// which most wallets should be able to satisfy. Otherwise, consider implementing
/// [`WalletSourceSync`], which can provide a default implementation of this trait when used with
/// [`WalletSync`].
///
/// For an asynchronous version of this trait, see [`CoinSelectionSource`].
///
/// (This is the interface implementations of CoinSelectionSourceSync written against these bindings implement. An
/// implementation is wrapped in an [`AnyCoinSelectionSourceSync`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyCoinSelectionSourceSync`]). An
/// implementation must not, in turn, keep alive anything which holds the implementation - directly
/// or through other objects: neither would ever be freed, nor would anything either of them holds.
/// An implementation which needs such an object holds a weak reference (of its language) to the
/// very object the application keeps, or releases its reference at shutdown. See "Object lifetimes
/// and reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait CoinSelectionSourceSync: Send + Sync {
	/// Performs coin selection of a set of UTXOs, with at least 1 confirmation each, that are
	/// available to spend. Implementations are free to pick their coin selection algorithm of
	/// choice, as long as the following requirements are met:
	///
	/// 1. `must_spend` contains a set of [`Input`]s that must be included in the transaction
	///    throughout coin selection, but must not be returned as part of the result.
	/// 2. `must_pay_to` contains a set of [`TxOut`]s that must be included in the transaction
	///    throughout coin selection. In some cases, like when funding an anchor transaction, this
	///    set is empty. Implementations should ensure they handle this correctly on their end,
	///    e.g., Bitcoin Core's `fundrawtransaction` RPC requires at least one output to be
	///    provided, in which case a zero-value empty OP_RETURN output can be used instead.
	/// 3. Enough inputs must be selected/contributed for the resulting transaction (including the
	///
	/// (documentation truncated - see the rust-lightning documentation)
	fn select_confirmed_utxos(&self, claim_id: Option<lightning::chain::ClaimId>, must_spend: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::Input>>, must_pay_to: Vec<bitcoin::transaction::TxOut>, target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> Result<std::sync::Arc<crate::lightning::util::wallet_utils::CoinSelection>, crate::UnitError>;
	/// Signs and provides the full witness for all inputs within the transaction known to the
	/// trait (i.e., any provided via [`CoinSelectionSourceSync::select_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of CoinSelectionSourceSync, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct CoinSelectionSourceSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn CoinSelectionSourceSync>,
}
impl lightning::util::wallet_utils::CoinSelectionSourceSync for CoinSelectionSourceSyncAdapter {
	fn select_confirmed_utxos(&self, claim_id: Option<lightning::chain::ClaimId>, must_spend: Vec<lightning::util::wallet_utils::Input>, must_pay_to: &[bitcoin::transaction::TxOut], target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> Result<lightning::util::wallet_utils::CoinSelection, ()> {
		let mut ret = self.inner.select_confirmed_utxos(claim_id.map(|inner_ret| inner_ret), must_spend.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::util::wallet_utils::Input { inner: std::sync::RwLock::new(inner_ret) })).collect(), must_pay_to.iter().map(|inner_val| Clone::clone(inner_val)).collect(), target_feerate_sat_per_1000_weight, max_tx_weight);
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, ()> {
		let mut ret = self.inner.sign_psbt(psbt);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// The implementation of CoinSelectionSourceSync an [`AnyCoinSelectionSourceSync`] holds: one of rust-lightning's own (held as the
/// mapped object, whose native implementation is called directly, a `match` away), or a (possibly foreign-language) implementation
/// of the [`CoinSelectionSourceSync`] trait, called through its adapter.
/// This is what native code generic over a CoinSelectionSourceSync is instantiated with (through the [`AnyCoinSelectionSourceSync`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum CoinSelectionSourceSyncImpl {
	/// A [`crate::lightning::util::wallet_utils::WalletSync`]
	WalletSync(std::sync::Arc<crate::lightning::util::wallet_utils::WalletSync>),
	/// A (possibly foreign-language) implementation of [`CoinSelectionSourceSync`]
	Foreign(CoinSelectionSourceSyncAdapter),
}
impl lightning::util::wallet_utils::CoinSelectionSourceSync for CoinSelectionSourceSyncImpl {
	#[inline]
	fn select_confirmed_utxos(&self, claim_id: Option<lightning::chain::ClaimId>, must_spend: Vec<lightning::util::wallet_utils::Input>, must_pay_to: &[bitcoin::transaction::TxOut], target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> Result<lightning::util::wallet_utils::CoinSelection, ()> {
		match self {
			CoinSelectionSourceSyncImpl::WalletSync(this_impl) => lightning::util::wallet_utils::CoinSelectionSourceSync::select_confirmed_utxos(&*this_impl.inner, claim_id, must_spend, must_pay_to, target_feerate_sat_per_1000_weight, max_tx_weight),
			CoinSelectionSourceSyncImpl::Foreign(this_impl) => lightning::util::wallet_utils::CoinSelectionSourceSync::select_confirmed_utxos(this_impl, claim_id, must_spend, must_pay_to, target_feerate_sat_per_1000_weight, max_tx_weight),
		}
	}
	#[inline]
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, ()> {
		match self {
			CoinSelectionSourceSyncImpl::WalletSync(this_impl) => lightning::util::wallet_utils::CoinSelectionSourceSync::sign_psbt(&*this_impl.inner, psbt),
			CoinSelectionSourceSyncImpl::Foreign(this_impl) => lightning::util::wallet_utils::CoinSelectionSourceSync::sign_psbt(this_impl, psbt),
		}
	}
}

/// Some implementation of CoinSelectionSourceSync: what is passed (and returned) wherever one is needed.
///
/// rust-lightning's own implementations ([`WalletSync`]) return this from
/// their `as_coin_selection_source_sync` method: the handle then shares the object it came from, and whatever
/// native code calls on it reaches that object's native implementation directly.
///
/// An implementation of the [`CoinSelectionSourceSync`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyCoinSelectionSourceSync` keeps the implementation it holds alive, and so does whatever it
/// is passed to, for as long as that holds it: the application may release the
/// `AnyCoinSelectionSourceSync` itself right after passing it on. An implementation must not store
/// an `AnyCoinSelectionSourceSync` of itself, nor anything else which holds it - directly or
/// through other objects: neither would ever be freed. Make the `AnyCoinSelectionSourceSync` where
/// it is passed instead. An implementation which needs an object it was given to holds a weak
/// reference (of its language) to the very object the application keeps, or releases its reference
/// at shutdown. See "Object lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyCoinSelectionSourceSync {
	/// The implementation held
	pub(crate) inner: CoinSelectionSourceSyncImpl,
}
impl core::ops::Deref for AnyCoinSelectionSourceSync {
	type Target = CoinSelectionSourceSyncImpl;
	fn deref(&self) -> &CoinSelectionSourceSyncImpl { &self.inner }
}
#[uniffi::export]
impl AnyCoinSelectionSourceSync {
	/// Wraps an implementation of the [`CoinSelectionSourceSync`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyCoinSelectionSourceSync` keeps `implementation` alive, and so does whatever it
	/// is passed to, for as long as that holds it. Do not store it in `implementation` itself, which
	/// would then never be freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn CoinSelectionSourceSync>) -> Self {
		Self { inner: CoinSelectionSourceSyncImpl::Foreign(CoinSelectionSourceSyncAdapter { inner: implementation }) }
	}
	/// Performs coin selection of a set of UTXOs, with at least 1 confirmation each, that are
	/// available to spend. Implementations are free to pick their coin selection algorithm of
	/// choice, as long as the following requirements are met:
	///
	/// 1. `must_spend` contains a set of [`Input`]s that must be included in the transaction
	///    throughout coin selection, but must not be returned as part of the result.
	/// 2. `must_pay_to` contains a set of [`TxOut`]s that must be included in the transaction
	///    throughout coin selection. In some cases, like when funding an anchor transaction, this
	///    set is empty. Implementations should ensure they handle this correctly on their end,
	///    e.g., Bitcoin Core's `fundrawtransaction` RPC requires at least one output to be
	///    provided, in which case a zero-value empty OP_RETURN output can be used instead.
	/// 3. Enough inputs must be selected/contributed for the resulting transaction (including the
	///
	/// (documentation truncated - see the rust-lightning documentation)
	pub fn select_confirmed_utxos(&self, claim_id: Option<lightning::chain::ClaimId>, must_spend: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::Input>>, must_pay_to: Vec<bitcoin::transaction::TxOut>, target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> Result<std::sync::Arc<crate::lightning::util::wallet_utils::CoinSelection>, crate::UnitError> {
		let mut ret = lightning::util::wallet_utils::CoinSelectionSourceSync::select_confirmed_utxos(&self.inner, claim_id.map(|inner_arg| inner_arg), must_spend.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &must_pay_to.into_iter().map(|inner_arg| inner_arg).collect::<Vec<_>>()[..], target_feerate_sat_per_1000_weight, max_tx_weight);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::util::wallet_utils::CoinSelection { inner: std::sync::RwLock::new(res) })),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Signs and provides the full witness for all inputs within the transaction known to the
	/// trait (i.e., any provided via [`CoinSelectionSourceSync::select_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	pub fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, crate::UnitError> {
		let mut ret = lightning::util::wallet_utils::CoinSelectionSourceSync::sign_psbt(&self.inner, psbt);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}
