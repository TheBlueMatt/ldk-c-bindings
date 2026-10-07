// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Types pertaining to funding channels.

/// The components of a splice's funding transaction that are contributed by one party.
#[derive(Clone, uniffi::Enum)]
pub enum SpliceContribution {
	/// When funds are added to a channel.
	SpliceIn {
		/// The amount to contribute to the splice.
		value: crate::custom_types::SatAmount,
		/// The inputs included in the splice's funding transaction to meet the contributed amount
		/// plus fees. Any excess amount will be sent to a change output.
		inputs: Vec<std::sync::Arc<crate::lightning::ln::funding::FundingTxInput>>,
		/// An optional change output script. This will be used if needed or, when not set,
		/// generated using [`SignerProvider::get_destination_script`].
		///
		/// [`SignerProvider::get_destination_script`]: crate::sign::SignerProvider::get_destination_script
		change_script: Option<bitcoin::script::ScriptBuf>,
	},
	/// When funds are removed from a channel.
	SpliceOut {
		/// The outputs to include in the splice's funding transaction. The total value of all
		/// outputs plus fees will be the amount that is removed.
		outputs: Vec<bitcoin::transaction::TxOut>,
	},
}
impl SpliceContribution {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::funding::SpliceContribution) -> Self {
		match native {
			lightning::ln::funding::SpliceContribution::SpliceIn { value, inputs, change_script, .. } => SpliceContribution::SpliceIn {
				value: Clone::clone(value),
				inputs: inputs.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::funding::FundingTxInput { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect(),
				change_script: change_script.as_ref().map(|inner_val| Clone::clone(inner_val)),
			},
			lightning::ln::funding::SpliceContribution::SpliceOut { outputs, .. } => SpliceContribution::SpliceOut {
				outputs: outputs.iter().map(|inner_val| Clone::clone(inner_val)).collect(),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SpliceContribution are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::funding::SpliceContribution {
		match self {
			SpliceContribution::SpliceIn { value, inputs, change_script, } => lightning::ln::funding::SpliceContribution::SpliceIn {
				value: value,
				inputs: inputs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(),
				change_script: change_script.map(|inner_arg| inner_arg),
			},
			SpliceContribution::SpliceOut { outputs, } => lightning::ln::funding::SpliceContribution::SpliceOut {
				outputs: outputs.into_iter().map(|inner_arg| inner_arg).collect(),
			},
		}
	}
}

/// An input to contribute to a channel's funding transaction either when using the v2 channel
/// establishment protocol or when splicing.
#[derive(uniffi::Object)]
pub struct FundingTxInput {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::funding::FundingTxInput>,
}
#[uniffi::export]
impl FundingTxInput {
	/// Serialize the FundingTxInput object into a byte array which can be read by FundingTxInput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a FundingTxInput from a byte array, created by FundingTxInput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::funding::FundingTxInput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(FundingTxInput { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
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
	pub fn new_p2wpkh(prevtx: bitcoin::transaction::Transaction, vout: u32) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::funding::FundingTxInput>::new_p2wpkh(prevtx, vout);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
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
	pub fn new_p2wsh(prevtx: bitcoin::transaction::Transaction, vout: u32, witness_weight: bitcoin::Weight) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::funding::FundingTxInput>::new_p2wsh(prevtx, vout, witness_weight);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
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
	pub fn new_p2tr_key_spend(prevtx: bitcoin::transaction::Transaction, vout: u32) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::funding::FundingTxInput>::new_p2tr_key_spend(prevtx, vout);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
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
	pub fn new_p2tr_script_spend(prevtx: bitcoin::transaction::Transaction, vout: u32, witness_weight: bitcoin::Weight) -> Result<Self, crate::LdkError> {
		let mut ret = <lightning::ln::funding::FundingTxInput>::new_p2tr_script_spend(prevtx, vout, witness_weight);
		match ret {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	/// The outpoint of the UTXO being spent.
	pub fn outpoint(&self) -> bitcoin::transaction::OutPoint {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.outpoint();
		ret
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
	/// Converts the [`FundingTxInput`] into a [`Utxo`] for coin selection.
	pub fn into_utxo(&self) -> std::sync::Arc<crate::lightning::events::bump_transaction::Utxo> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.into_utxo();
		std::sync::Arc::new(crate::lightning::events::bump_transaction::Utxo { inner: std::sync::RwLock::new(ret) })
	}
}
