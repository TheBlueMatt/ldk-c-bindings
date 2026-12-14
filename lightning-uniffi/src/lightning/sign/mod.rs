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
#[uniffi::export(Debug, Eq, Hash)]
pub struct DelayedPaymentOutputDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::DelayedPaymentOutputDescriptor>,
}
impl core::fmt::Debug for DelayedPaymentOutputDescriptor {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for DelayedPaymentOutputDescriptor {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for DelayedPaymentOutputDescriptor {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl DelayedPaymentOutputDescriptor {
	/// Constructs a new DelayedPaymentOutputDescriptor given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>, per_commitment_point_arg: bitcoin::secp256k1::PublicKey, to_self_delay_arg: u16, output_arg: bitcoin::transaction::TxOut, revocation_pubkey_arg: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>, channel_keys_id_arg: crate::custom_types::Bytes32, channel_value_satoshis_arg: u64, channel_transaction_parameters_arg: Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::sign::DelayedPaymentOutputDescriptor {
			outpoint: { let inner_lock = outpoint_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			per_commitment_point: per_commitment_point_arg,
			to_self_delay: to_self_delay_arg,
			output: output_arg,
			revocation_pubkey: { let inner_lock = revocation_pubkey_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			channel_keys_id: channel_keys_id_arg.0,
			channel_value_satoshis: channel_value_satoshis_arg,
			channel_transaction_parameters: channel_transaction_parameters_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&**inner_lock) }),
		}) }
	}
	/// Serialize the DelayedPaymentOutputDescriptor object into a byte array which can be read by DelayedPaymentOutputDescriptor::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a DelayedPaymentOutputDescriptor from a byte array, created by DelayedPaymentOutputDescriptor::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::sign::DelayedPaymentOutputDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The outpoint which is spendable.
	///
	/// The returned value is a copy: changing it does not change this DelayedPaymentOutputDescriptor. To change this
	/// DelayedPaymentOutputDescriptor, pass the changed value to `set_outpoint`.
	pub fn get_outpoint(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outpoint;
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The outpoint which is spendable.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this DelayedPaymentOutputDescriptor.
	pub fn set_outpoint(&self, val: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>) {
		self.inner.write().unwrap().outpoint = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Per commitment point to derive the delayed payment key by key holder.
	pub fn get_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).per_commitment_point;
		Clone::clone(inner_val)
	}
	/// Per commitment point to derive the delayed payment key by key holder.
	pub fn set_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().per_commitment_point = val;
	}
	/// The `nSequence` value which must be set in the spending input to satisfy the `OP_CSV` in
	/// the witness_script.
	pub fn get_to_self_delay(&self) -> u16 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).to_self_delay;
		*inner_val
	}
	/// The `nSequence` value which must be set in the spending input to satisfy the `OP_CSV` in
	/// the witness_script.
	pub fn set_to_self_delay(&self, val: u16) {
		self.inner.write().unwrap().to_self_delay = val;
	}
	/// The output which is referenced by the given outpoint.
	pub fn get_output(&self) -> bitcoin::transaction::TxOut {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).output;
		Clone::clone(inner_val)
	}
	/// The output which is referenced by the given outpoint.
	pub fn set_output(&self, val: bitcoin::transaction::TxOut) {
		self.inner.write().unwrap().output = val;
	}
	/// The revocation point specific to the commitment transaction which was broadcast. Used to
	/// derive the witnessScript for this output.
	///
	/// The returned value is a copy: changing it does not change this DelayedPaymentOutputDescriptor. To change this
	/// DelayedPaymentOutputDescriptor, pass the changed value to `set_revocation_pubkey`.
	pub fn get_revocation_pubkey(&self) -> std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).revocation_pubkey;
		std::sync::Arc::new(crate::lightning::ln::channel_keys::RevocationKey { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The revocation point specific to the commitment transaction which was broadcast. Used to
	/// derive the witnessScript for this output.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this DelayedPaymentOutputDescriptor.
	pub fn set_revocation_pubkey(&self, val: std::sync::Arc<crate::lightning::ln::channel_keys::RevocationKey>) {
		self.inner.write().unwrap().revocation_pubkey = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Arbitrary identification information returned by a call to [`ChannelSigner::channel_keys_id`].
	/// This may be useful in re-deriving keys used in the channel to spend the output.
	pub fn get_channel_keys_id(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_keys_id;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// Arbitrary identification information returned by a call to [`ChannelSigner::channel_keys_id`].
	/// This may be useful in re-deriving keys used in the channel to spend the output.
	pub fn set_channel_keys_id(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().channel_keys_id = val.0;
	}
	/// The value of the channel which this output originated from, possibly indirectly.
	pub fn get_channel_value_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_value_satoshis;
		*inner_val
	}
	/// The value of the channel which this output originated from, possibly indirectly.
	pub fn set_channel_value_satoshis(&self, val: u64) {
		self.inner.write().unwrap().channel_value_satoshis = val;
	}
	/// The channel public keys and other parameters needed to generate a spending transaction or
	/// to provide to a signer.
	///
	/// Added as optional, but always `Some` if the descriptor was produced in v0.0.123 or later.
	///
	/// The returned value is a copy: changing it does not change this DelayedPaymentOutputDescriptor. To change this
	/// DelayedPaymentOutputDescriptor, pass the changed value to `set_channel_transaction_parameters`.
	pub fn get_channel_transaction_parameters(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_transaction_parameters;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(inner_val))) }))
	}
	/// The channel public keys and other parameters needed to generate a spending transaction or
	/// to provide to a signer.
	///
	/// Added as optional, but always `Some` if the descriptor was produced in v0.0.123 or later.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this DelayedPaymentOutputDescriptor.
	pub fn set_channel_transaction_parameters(&self, val: Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>>) {
		self.inner.write().unwrap().channel_transaction_parameters = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&**inner_lock) });
	}
	/// Creates a copy of this DelayedPaymentOutputDescriptor: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The maximum length a well-formed witness spending one of these should have.
	///
	/// This depends on the descriptor's [`to_self_delay`], whose `OP_CSV` push in the revocable
	/// redeemscript varies in length.
	///
	/// Note: If you have the `grind_signatures` feature enabled, this will be at least 1 byte
	/// shorter.
	///
	/// [`to_self_delay`]: Self::to_self_delay
	pub fn max_witness_length(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.max_witness_length();
		ret
	}
}

/// Information about a spendable output to our \"payment key\".
///
/// See [`SpendableOutputDescriptor::StaticPaymentOutput`] for more details on how to spend this.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct StaticPaymentOutputDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::StaticPaymentOutputDescriptor>,
}
impl core::fmt::Debug for StaticPaymentOutputDescriptor {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for StaticPaymentOutputDescriptor {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for StaticPaymentOutputDescriptor {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl StaticPaymentOutputDescriptor {
	/// Constructs a new StaticPaymentOutputDescriptor given each field
	#[uniffi::constructor]
	pub fn new(outpoint_arg: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>, output_arg: bitcoin::transaction::TxOut, channel_keys_id_arg: crate::custom_types::Bytes32, channel_value_satoshis_arg: u64, channel_transaction_parameters_arg: Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::sign::StaticPaymentOutputDescriptor {
			outpoint: { let inner_lock = outpoint_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			output: output_arg,
			channel_keys_id: channel_keys_id_arg.0,
			channel_value_satoshis: channel_value_satoshis_arg,
			channel_transaction_parameters: channel_transaction_parameters_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&**inner_lock) }),
		}) }
	}
	/// Serialize the StaticPaymentOutputDescriptor object into a byte array which can be read by StaticPaymentOutputDescriptor::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a StaticPaymentOutputDescriptor from a byte array, created by StaticPaymentOutputDescriptor::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::sign::StaticPaymentOutputDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The outpoint which is spendable.
	///
	/// The returned value is a copy: changing it does not change this StaticPaymentOutputDescriptor. To change this
	/// StaticPaymentOutputDescriptor, pass the changed value to `set_outpoint`.
	pub fn get_outpoint(&self) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).outpoint;
		std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The outpoint which is spendable.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this StaticPaymentOutputDescriptor.
	pub fn set_outpoint(&self, val: std::sync::Arc<crate::lightning::chain::transaction::OutPoint>) {
		self.inner.write().unwrap().outpoint = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The output which is referenced by the given outpoint.
	pub fn get_output(&self) -> bitcoin::transaction::TxOut {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).output;
		Clone::clone(inner_val)
	}
	/// The output which is referenced by the given outpoint.
	pub fn set_output(&self, val: bitcoin::transaction::TxOut) {
		self.inner.write().unwrap().output = val;
	}
	/// Arbitrary identification information returned by a call to [`ChannelSigner::channel_keys_id`].
	/// This may be useful in re-deriving keys used in the channel to spend the output.
	pub fn get_channel_keys_id(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_keys_id;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// Arbitrary identification information returned by a call to [`ChannelSigner::channel_keys_id`].
	/// This may be useful in re-deriving keys used in the channel to spend the output.
	pub fn set_channel_keys_id(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().channel_keys_id = val.0;
	}
	/// The value of the channel which this transactions spends.
	pub fn get_channel_value_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_value_satoshis;
		*inner_val
	}
	/// The value of the channel which this transactions spends.
	pub fn set_channel_value_satoshis(&self, val: u64) {
		self.inner.write().unwrap().channel_value_satoshis = val;
	}
	/// The necessary channel parameters that need to be provided to the signer.
	///
	/// Added as optional, but always `Some` if the descriptor was produced in v0.0.117 or later.
	///
	/// The returned value is a copy: changing it does not change this StaticPaymentOutputDescriptor. To change this
	/// StaticPaymentOutputDescriptor, pass the changed value to `set_channel_transaction_parameters`.
	pub fn get_channel_transaction_parameters(&self) -> Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_transaction_parameters;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(inner_val))) }))
	}
	/// The necessary channel parameters that need to be provided to the signer.
	///
	/// Added as optional, but always `Some` if the descriptor was produced in v0.0.117 or later.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this StaticPaymentOutputDescriptor.
	pub fn set_channel_transaction_parameters(&self, val: Option<std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>>) {
		self.inner.write().unwrap().channel_transaction_parameters = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&**inner_lock) });
	}
	/// Creates a copy of this StaticPaymentOutputDescriptor: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the `witness_script` of the spendable output.
	///
	/// Note that this will only return `Some` for [`StaticPaymentOutputDescriptor`]s that
	/// originated from an anchor outputs channel, as they take the form of a P2WSH script.
	pub fn witness_script(&self) -> Option<bitcoin::script::ScriptBuf> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.witness_script();
		ret.map(|inner_ret| inner_ret)
	}
	/// The maximum length a well-formed witness spending one of these should have.
	///
	/// Note: If you have the `grind_signatures` feature enabled, this will be at least 1 byte
	/// shorter.
	pub fn max_witness_length(&self) -> u64 {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.max_witness_length();
		ret
	}
	/// Returns true if spending this output requires a transaction with a CheckSequenceVerify
	/// value of at least 1.
	pub fn needs_csv_1_for_spend(&self) -> bool {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.needs_csv_1_for_spend();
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
		channel_keys_id: Option<crate::custom_types::Bytes32>,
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
				outpoint: std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(Clone::clone(outpoint)) }),
				output: Clone::clone(output),
				channel_keys_id: channel_keys_id.as_ref().map(|inner_val| crate::custom_types::Bytes32(*inner_val)),
			},
			lightning::sign::SpendableOutputDescriptor::DelayedPaymentOutput(orig_a, ..) => SpendableOutputDescriptor::DelayedPaymentOutput(std::sync::Arc::new(crate::lightning::sign::DelayedPaymentOutputDescriptor { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			lightning::sign::SpendableOutputDescriptor::StaticPaymentOutput(orig_a, ..) => SpendableOutputDescriptor::StaticPaymentOutput(std::sync::Arc::new(crate::lightning::sign::StaticPaymentOutputDescriptor { inner: std::sync::RwLock::new(Clone::clone(orig_a)) })),
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of SpendableOutputDescriptor are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::sign::SpendableOutputDescriptor {
		match self {
			SpendableOutputDescriptor::StaticOutput { outpoint, output, channel_keys_id, } => lightning::sign::SpendableOutputDescriptor::StaticOutput {
				outpoint: { let inner_lock = outpoint.inner.read().unwrap(); Clone::clone(&*inner_lock) },
				output: output,
				channel_keys_id: channel_keys_id.map(|inner_arg| inner_arg.0),
			},
			SpendableOutputDescriptor::DelayedPaymentOutput(orig_a) => lightning::sign::SpendableOutputDescriptor::DelayedPaymentOutput({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			SpendableOutputDescriptor::StaticPaymentOutput(orig_a) => lightning::sign::SpendableOutputDescriptor::StaticPaymentOutput({ let inner_lock = orig_a.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
		}
	}
}

/// Serialize the SpendableOutputDescriptor into a byte array which can be read by spendable_output_descriptor_read
#[uniffi::export]
pub fn spendable_output_descriptor_write(obj: crate::lightning::sign::SpendableOutputDescriptor) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a SpendableOutputDescriptor from a byte array, created by spendable_output_descriptor_write
#[uniffi::export]
pub fn spendable_output_descriptor_read(ser: Vec<u8>) -> Result<crate::lightning::sign::SpendableOutputDescriptor, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::sign::SpendableOutputDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
		Ok(res) => Ok(crate::lightning::sign::SpendableOutputDescriptor::from_native(&res)),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}

/// Creates an unsigned [`Psbt`] which spends the given descriptors to
/// the given outputs, plus an output to the given change destination (if sufficient
/// change value remains). The PSBT will have a feerate, at least, of the given value.
///
/// The `locktime` argument is used to set the transaction's locktime. If `None`, the
/// transaction will have a locktime of 0. It it recommended to set this to the current block
/// height to avoid fee sniping, unless you have some specific reason to use a different
/// locktime.
///
/// Returns the PSBT and expected max transaction weight.
///
/// Returns `Err(())` if the output value is greater than the input value minus required fee,
/// if a descriptor was duplicated, or if an output descriptor `script_pubkey`
/// does not match the one we can spend.
///
/// We do not enforce that outputs meet the dust limit or that any output scripts are standard.
#[uniffi::export]
pub fn spendable_output_descriptor_create_spendable_outputs_psbt(descriptors: Vec<crate::lightning::sign::SpendableOutputDescriptor>, outputs: Vec<bitcoin::transaction::TxOut>, change_destination_script: bitcoin::script::ScriptBuf, feerate_sat_per_1000_weight: u32, locktime: Option<bitcoin::locktime::absolute::LockTime>) -> Result<crate::tuples::TuplePsbtU64, crate::UnitError> {
	let mut ret = lightning::sign::SpendableOutputDescriptor::create_spendable_outputs_psbt(&bitcoin::secp256k1::global::SECP256K1, &descriptors.into_iter().map(|inner_arg| inner_arg.into_native()).collect::<Vec<_>>().iter().collect::<Vec<_>>()[..], outputs.into_iter().map(|inner_arg| inner_arg).collect(), change_destination_script, feerate_sat_per_1000_weight, locktime.map(|inner_arg| inner_arg));
	match ret {
		Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TuplePsbtU64 { a: orig_a, b: orig_b, } }),
		Err(()) => Err(crate::UnitError::Unit),
	}
}

/// Returns the outpoint of the spendable output.
#[uniffi::export]
pub fn spendable_output_descriptor_spendable_outpoint(this: crate::lightning::sign::SpendableOutputDescriptor) -> std::sync::Arc<crate::lightning::chain::transaction::OutPoint> {
	let this_native = this.into_native();
	let mut ret = lightning::sign::SpendableOutputDescriptor::spendable_outpoint(&this_native);
	std::sync::Arc::new(crate::lightning::chain::transaction::OutPoint { inner: std::sync::RwLock::new(ret) })
}

/// The parameters required to derive a channel signer via [`SignerProvider`].
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct ChannelDerivationParameters {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::ChannelDerivationParameters>,
}
impl core::fmt::Debug for ChannelDerivationParameters {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for ChannelDerivationParameters {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ChannelDerivationParameters {
	/// Constructs a new ChannelDerivationParameters given each field
	#[uniffi::constructor]
	pub fn new(value_satoshis_arg: u64, keys_id_arg: crate::custom_types::Bytes32, transaction_parameters_arg: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::sign::ChannelDerivationParameters {
			value_satoshis: value_satoshis_arg,
			keys_id: keys_id_arg.0,
			transaction_parameters: { let inner_lock = transaction_parameters_arg.inner.read().unwrap(); Clone::clone(&**inner_lock) },
		}) }
	}
	/// Serialize the ChannelDerivationParameters object into a byte array which can be read by ChannelDerivationParameters::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a ChannelDerivationParameters from a byte array, created by ChannelDerivationParameters::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::sign::ChannelDerivationParameters as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The value in satoshis of the channel we're attempting to spend the anchor output of.
	pub fn get_value_satoshis(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).value_satoshis;
		*inner_val
	}
	/// The value in satoshis of the channel we're attempting to spend the anchor output of.
	pub fn set_value_satoshis(&self, val: u64) {
		self.inner.write().unwrap().value_satoshis = val;
	}
	/// The unique identifier to re-derive the signer for the associated channel.
	pub fn get_keys_id(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).keys_id;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// The unique identifier to re-derive the signer for the associated channel.
	pub fn set_keys_id(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().keys_id = val.0;
	}
	/// The necessary channel parameters that need to be provided to the signer.
	///
	/// The returned value is a copy: changing it does not change this ChannelDerivationParameters. To change this
	/// ChannelDerivationParameters, pass the changed value to `set_transaction_parameters`.
	pub fn get_transaction_parameters(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).transaction_parameters;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelTransactionParameters { inner: std::sync::RwLock::new(std::sync::Arc::new(Clone::clone(inner_val))) })
	}
	/// The necessary channel parameters that need to be provided to the signer.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this ChannelDerivationParameters.
	pub fn set_transaction_parameters(&self, val: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>) {
		self.inner.write().unwrap().transaction_parameters = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&**inner_lock) };
	}
	/// Creates a copy of this ChannelDerivationParameters: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A descriptor used to sign for a commitment transaction's HTLC output.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct HTLCDescriptor {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::HTLCDescriptor>,
}
impl core::fmt::Debug for HTLCDescriptor {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for HTLCDescriptor {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl HTLCDescriptor {
	/// Constructs a new HTLCDescriptor given each field
	#[uniffi::constructor]
	pub fn new(channel_derivation_parameters_arg: std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters>, commitment_txid_arg: bitcoin::hash_types::Txid, per_commitment_number_arg: u64, per_commitment_point_arg: bitcoin::secp256k1::PublicKey, feerate_per_kw_arg: u32, htlc_arg: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>, preimage_arg: Option<lightning_types::payment::PaymentPreimage>, counterparty_sig_arg: bitcoin::secp256k1::ecdsa::Signature) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::sign::HTLCDescriptor {
			channel_derivation_parameters: { let inner_lock = channel_derivation_parameters_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			commitment_txid: commitment_txid_arg,
			per_commitment_number: per_commitment_number_arg,
			per_commitment_point: per_commitment_point_arg,
			feerate_per_kw: feerate_per_kw_arg,
			htlc: { let inner_lock = htlc_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			preimage: preimage_arg.map(|inner_arg| inner_arg),
			counterparty_sig: counterparty_sig_arg,
		}) }
	}
	/// Serialize the HTLCDescriptor object into a byte array which can be read by HTLCDescriptor::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a HTLCDescriptor from a byte array, created by HTLCDescriptor::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::sign::HTLCDescriptor as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The parameters required to derive the signer for the HTLC input.
	///
	/// The returned value is a copy: changing it does not change this HTLCDescriptor. To change this
	/// HTLCDescriptor, pass the changed value to `set_channel_derivation_parameters`.
	pub fn get_channel_derivation_parameters(&self) -> std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_derivation_parameters;
		std::sync::Arc::new(crate::lightning::sign::ChannelDerivationParameters { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The parameters required to derive the signer for the HTLC input.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this HTLCDescriptor.
	pub fn set_channel_derivation_parameters(&self, val: std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters>) {
		self.inner.write().unwrap().channel_derivation_parameters = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The txid of the commitment transaction in which the HTLC output lives.
	pub fn get_commitment_txid(&self) -> bitcoin::hash_types::Txid {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).commitment_txid;
		Clone::clone(inner_val)
	}
	/// The txid of the commitment transaction in which the HTLC output lives.
	pub fn set_commitment_txid(&self, val: bitcoin::hash_types::Txid) {
		self.inner.write().unwrap().commitment_txid = val;
	}
	/// The number of the commitment transaction in which the HTLC output lives.
	pub fn get_per_commitment_number(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).per_commitment_number;
		*inner_val
	}
	/// The number of the commitment transaction in which the HTLC output lives.
	pub fn set_per_commitment_number(&self, val: u64) {
		self.inner.write().unwrap().per_commitment_number = val;
	}
	/// The key tweak corresponding to the number of the commitment transaction in which the HTLC
	/// output lives. This tweak is applied to all the basepoints for both parties in the channel to
	/// arrive at unique keys per commitment.
	///
	/// See <https://github.com/lightning/bolts/blob/master/03-transactions.md#keys> for more info.
	pub fn get_per_commitment_point(&self) -> bitcoin::secp256k1::PublicKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).per_commitment_point;
		Clone::clone(inner_val)
	}
	/// The key tweak corresponding to the number of the commitment transaction in which the HTLC
	/// output lives. This tweak is applied to all the basepoints for both parties in the channel to
	/// arrive at unique keys per commitment.
	///
	/// See <https://github.com/lightning/bolts/blob/master/03-transactions.md#keys> for more info.
	pub fn set_per_commitment_point(&self, val: bitcoin::secp256k1::PublicKey) {
		self.inner.write().unwrap().per_commitment_point = val;
	}
	/// The feerate to use on the HTLC claiming transaction. This is always `0` for HTLCs
	/// originating from a channel supporting anchor outputs, otherwise it is the channel's
	/// negotiated feerate at the time the commitment transaction was built.
	pub fn get_feerate_per_kw(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).feerate_per_kw;
		*inner_val
	}
	/// The feerate to use on the HTLC claiming transaction. This is always `0` for HTLCs
	/// originating from a channel supporting anchor outputs, otherwise it is the channel's
	/// negotiated feerate at the time the commitment transaction was built.
	pub fn set_feerate_per_kw(&self, val: u32) {
		self.inner.write().unwrap().feerate_per_kw = val;
	}
	/// The details of the HTLC as it appears in the commitment transaction.
	///
	/// The returned value is a copy: changing it does not change this HTLCDescriptor. To change this
	/// HTLCDescriptor, pass the changed value to `set_htlc`.
	pub fn get_htlc(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc;
		std::sync::Arc::new(crate::lightning::ln::chan_utils::HTLCOutputInCommitment { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// The details of the HTLC as it appears in the commitment transaction.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this HTLCDescriptor.
	pub fn set_htlc(&self, val: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>) {
		self.inner.write().unwrap().htlc = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// The preimage, if `Some`, to claim the HTLC output with. If `None`, the timeout path must be
	/// taken.
	pub fn get_preimage(&self) -> Option<lightning_types::payment::PaymentPreimage> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).preimage;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The preimage, if `Some`, to claim the HTLC output with. If `None`, the timeout path must be
	/// taken.
	pub fn set_preimage(&self, val: Option<lightning_types::payment::PaymentPreimage>) {
		self.inner.write().unwrap().preimage = val.map(|inner_arg| inner_arg);
	}
	/// The counterparty's signature required to spend the HTLC output.
	pub fn get_counterparty_sig(&self) -> bitcoin::secp256k1::ecdsa::Signature {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).counterparty_sig;
		Clone::clone(inner_val)
	}
	/// The counterparty's signature required to spend the HTLC output.
	pub fn set_counterparty_sig(&self, val: bitcoin::secp256k1::ecdsa::Signature) {
		self.inner.write().unwrap().counterparty_sig = val;
	}
	/// Creates a copy of this HTLCDescriptor: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the outpoint of the HTLC output in the commitment transaction. This is the outpoint
	/// being spent by the HTLC input in the HTLC transaction.
	pub fn outpoint(&self) -> bitcoin::transaction::OutPoint {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.outpoint();
		ret
	}
	/// Returns the UTXO to be spent by the HTLC input, which can be obtained via
	/// [`Self::unsigned_tx_input`].
	pub fn previous_utxo(&self) -> bitcoin::transaction::TxOut {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.previous_utxo(&bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Returns the unsigned transaction input spending the HTLC output in the commitment
	/// transaction.
	pub fn unsigned_tx_input(&self) -> bitcoin::transaction::TxIn {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.unsigned_tx_input();
		ret
	}
	/// Returns the delayed output created as a result of spending the HTLC output in the commitment
	/// transaction.
	pub fn tx_output(&self) -> bitcoin::transaction::TxOut {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tx_output(&bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Returns the witness script of the HTLC output in the commitment transaction.
	pub fn witness_script(&self) -> bitcoin::script::ScriptBuf {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.witness_script(&bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	/// Returns the fully signed witness required to spend the HTLC output in the commitment
	/// transaction.
	pub fn tx_input_witness(&self, signature: bitcoin::secp256k1::ecdsa::Signature, witness_script: bitcoin::script::ScriptBuf) -> bitcoin::Witness {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.tx_input_witness(&signature, &witness_script);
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
}

/// A holder for a (possibly foreign-language) implementation of ChannelSigner,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct ChannelSignerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn ChannelSigner>,
}
/// Transparent view through which [`ChannelSignerAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct ChannelSignerAdapterRef(ChannelSignerAdapter);
impl core::ops::Deref for ChannelSignerAdapter {
	type Target = ChannelSignerAdapterRef;
	fn deref(&self) -> &ChannelSignerAdapterRef {
		// SAFETY: ChannelSignerAdapterRef is a repr(transparent) wrapper around ChannelSignerAdapter
		unsafe { &*(self as *const ChannelSignerAdapter as *const ChannelSignerAdapterRef) }
	}
}
impl Clone for ChannelSignerAdapterRef {
	fn clone(&self) -> Self { ChannelSignerAdapterRef(self.0.clone()) }
}
impl lightning::sign::ChannelSigner for ChannelSignerAdapterRef {
	fn get_per_commitment_point(&self, idx: u64, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::secp256k1::PublicKey, ()> {
		let mut ret = self.0.inner.get_per_commitment_point(idx);
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn release_commitment_secret(&self, idx: u64) -> Result<[u8; 32], ()> {
		let mut ret = self.0.inner.release_commitment_secret(idx);
		match ret {
			Ok(res) => Ok(res.0),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn validate_holder_commitment(&self, holder_tx: &lightning::ln::chan_utils::HolderCommitmentTransaction, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), ()> {
		let mut ret = self.0.inner.validate_holder_commitment(std::sync::Arc::new(crate::lightning::ln::chan_utils::HolderCommitmentTransaction { inner: std::sync::RwLock::new(Clone::clone(holder_tx)) }), outbound_htlc_preimages.into_iter().map(|inner_ret| inner_ret).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn validate_counterparty_revocation(&self, idx: u64, secret: &bitcoin::secp256k1::SecretKey) -> Result<(), ()> {
		let mut ret = self.0.inner.validate_counterparty_revocation(idx, Clone::clone(secret));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn pubkeys(&self, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> lightning::ln::chan_utils::ChannelPublicKeys {
		let mut ret = self.0.inner.pubkeys();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> bitcoin::secp256k1::PublicKey {
		let mut ret = self.0.inner.new_funding_pubkey(splice_parent_funding_txid);
		ret
	}
	fn channel_keys_id(&self) -> [u8; 32] {
		let mut ret = self.0.inner.channel_keys_id();
		ret.0
	}
}
impl lightning::sign::ChannelSigner for ChannelSignerAdapter {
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

/// Represents the secret key material used for encrypting Peer Storage.
#[derive(uniffi::Object)]
#[uniffi::export(Eq)]
pub struct PeerStorageKey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::PeerStorageKey>,
}
impl core::cmp::PartialEq for PeerStorageKey {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl PeerStorageKey {
	/// Constructs a new PeerStorageKey given each field
	#[uniffi::constructor]
	pub fn new(inner_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::sign::PeerStorageKey {
			inner: inner_arg.0,
		}) }
	}
	/// Represents the key used to encrypt and decrypt Peer Storage.
	pub fn get_inner(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).inner;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// Represents the key used to encrypt and decrypt Peer Storage.
	pub fn set_inner(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().inner = val.0;
	}
	/// Creates a copy of this PeerStorageKey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A secret key used to authenticate message contexts in received [`BlindedMessagePath`]s.
///
/// This key ensures that a node only accepts incoming messages delivered through
/// blinded paths that it constructed itself.
///
/// [`BlindedMessagePath`]: crate::blinded_path::message::BlindedMessagePath
#[derive(uniffi::Object)]
#[uniffi::export(Eq)]
pub struct ReceiveAuthKey {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::ReceiveAuthKey>,
}
impl core::cmp::PartialEq for ReceiveAuthKey {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl ReceiveAuthKey {
	/// Constructs a new ReceiveAuthKey given each field
	#[uniffi::constructor]
	pub fn new(a_arg: crate::custom_types::Bytes32) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::sign::ReceiveAuthKey(
			a_arg.0,
		)) }
	}
	pub fn get_a(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).0;
		crate::custom_types::Bytes32(*inner_val)
	}
	pub fn set_a(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().0 = val.0;
	}
	/// Creates a copy of this ReceiveAuthKey: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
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
	fn get_secure_random_bytes(&self) -> crate::custom_types::Bytes32;
}

/// A holder for a (possibly foreign-language) implementation of EntropySource,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct EntropySourceAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn EntropySource>,
}
/// Transparent view through which [`EntropySourceAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct EntropySourceAdapterRef(EntropySourceAdapter);
impl core::ops::Deref for EntropySourceAdapter {
	type Target = EntropySourceAdapterRef;
	fn deref(&self) -> &EntropySourceAdapterRef {
		// SAFETY: EntropySourceAdapterRef is a repr(transparent) wrapper around EntropySourceAdapter
		unsafe { &*(self as *const EntropySourceAdapter as *const EntropySourceAdapterRef) }
	}
}
impl Clone for EntropySourceAdapterRef {
	fn clone(&self) -> Self { EntropySourceAdapterRef(self.0.clone()) }
}
impl lightning::sign::EntropySource for EntropySourceAdapterRef {
	fn get_secure_random_bytes(&self) -> [u8; 32] {
		let mut ret = self.0.inner.get_secure_random_bytes();
		ret.0
	}
}

/// A trait that can handle cryptographic operations at the scope level of a node.
///
/// Instantiations of this trait should generally be shared by reference across the lightning
/// node's components, e.g. the [`NodeSigner`]s provided to [`PeerManager`] and [`ChannelManager`],
/// etc. MUST all return the same value for a given input.
///
/// [`PeerManager`]: crate::ln::peer_handler::PeerManager
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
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
	fn get_node_id(&self, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, crate::UnitError>;
	/// Gets the ECDH shared secret of our node secret and `other_key`, multiplying by `tweak` if
	/// one is provided. Note that this tweak can be applied to `other_key` instead of our node
	/// secret, though this is less efficient.
	///
	/// Note that if this fails while attempting to forward an HTLC, LDK will panic. The error
	/// should be resolved to allow LDK to resume forwarding HTLCs.
	///
	/// Errors if the [`Recipient`] variant is not supported by the implementation.
	fn ecdh(&self, recipient: crate::lightning::sign::Recipient, other_key: bitcoin::secp256k1::PublicKey, tweak: Option<bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, crate::UnitError>;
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
	fn sign_invoice(&self, invoice: std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice>, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, crate::UnitError>;
	/// Signs the [`TaggedHash`] of a BOLT 12 invoice.
	///
	/// May be called by a function passed to [`UnsignedBolt12Invoice::sign`] where `invoice` is the
	/// callee.
	///
	/// Implementors may check that the `invoice` is expected rather than blindly signing the tagged
	/// hash. An `Ok` result should sign `invoice.tagged_hash().as_digest()` with the node's signing
	/// key or an ephemeral key to preserve privacy, whichever is associated with
	/// [`UnsignedBolt12Invoice::signing_pubkey`].
	///
	/// [`TaggedHash`]: crate::offers::merkle::TaggedHash
	fn sign_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError>;
	/// Sign a gossip message.
	///
	/// Note that if this fails, LDK may panic and the message will not be broadcast to the network
	/// or a possible channel counterparty. If LDK panics, the error should be resolved to allow the
	/// message to be broadcast, as otherwise it may prevent one from receiving funds over the
	/// corresponding channel.
	fn sign_gossip_message(&self, msg: crate::lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError>;
	/// Sign an arbitrary message with the node's secret key.
	///
	/// Creates a digital signature of a message given the node's secret. The message is prefixed
	/// with \"Lightning Signed Message:\" before signing. See [this description of the format](https://web.archive.org/web/20191010011846/https://twitter.com/rusty_twit/status/1182102005914800128)
	/// for more details.
	///
	/// A receiver knowing the node's id and the message can be sure that the signature was generated by the caller.
	/// An `Err` can be returned to signal that the signer is unavailable / cannot produce a valid
	/// signature, including if the prefixed message would itself be the serialization of a signed
	/// gossip message, as its signature could otherwise be replayed as a gossip message signature.
	fn sign_message(&self, msg: Vec<u8>) -> Result<String, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of NodeSigner,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct NodeSignerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn NodeSigner>,
}
/// Transparent view through which [`NodeSignerAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct NodeSignerAdapterRef(NodeSignerAdapter);
impl core::ops::Deref for NodeSignerAdapter {
	type Target = NodeSignerAdapterRef;
	fn deref(&self) -> &NodeSignerAdapterRef {
		// SAFETY: NodeSignerAdapterRef is a repr(transparent) wrapper around NodeSignerAdapter
		unsafe { &*(self as *const NodeSignerAdapter as *const NodeSignerAdapterRef) }
	}
}
impl Clone for NodeSignerAdapterRef {
	fn clone(&self) -> Self { NodeSignerAdapterRef(self.0.clone()) }
}
impl lightning::sign::NodeSigner for NodeSignerAdapterRef {
	fn get_expanded_key(&self) -> lightning::ln::inbound_payment::ExpandedKey {
		let mut ret = self.0.inner.get_expanded_key();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn get_peer_storage_key(&self) -> lightning::sign::PeerStorageKey {
		let mut ret = self.0.inner.get_peer_storage_key();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn get_receive_auth_key(&self) -> lightning::sign::ReceiveAuthKey {
		let mut ret = self.0.inner.get_receive_auth_key();
		{ let inner_lock = ret.inner.read().unwrap(); Clone::clone(&*inner_lock) }
	}
	fn get_node_id(&self, recipient: lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, ()> {
		let mut ret = self.0.inner.get_node_id(crate::lightning::sign::Recipient::from_native(&recipient));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn ecdh(&self, recipient: lightning::sign::Recipient, other_key: &bitcoin::secp256k1::PublicKey, tweak: Option<&bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, ()> {
		let mut ret = self.0.inner.ecdh(crate::lightning::sign::Recipient::from_native(&recipient), Clone::clone(other_key), tweak.map(|inner_val| Clone::clone(inner_val)));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_invoice(&self, invoice: &lightning_invoice::RawBolt11Invoice, recipient: lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, ()> {
		let mut ret = self.0.inner.sign_invoice(std::sync::Arc::new(crate::lightning_invoice::RawBolt11Invoice { inner: std::sync::RwLock::new(Clone::clone(invoice)) }), crate::lightning::sign::Recipient::from_native(&recipient));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_bolt12_invoice(&self, invoice: &lightning::offers::invoice::UnsignedBolt12Invoice) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		let mut ret = self.0.inner.sign_bolt12_invoice(std::sync::Arc::new(crate::lightning::offers::invoice::UnsignedBolt12Invoice { inner: std::sync::RwLock::new(Clone::clone(invoice)) }));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_gossip_message(&self, msg: lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
		let mut ret = self.0.inner.sign_gossip_message(crate::lightning::ln::msgs::UnsignedGossipMessage::from_native(&msg));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn sign_message(&self, msg: &[u8]) -> Result<String, ()> {
		let mut ret = self.0.inner.sign_message(msg.iter().map(|inner_val| *inner_val).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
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
	fn spend_spendable_outputs(&self, descriptors: Vec<crate::lightning::sign::SpendableOutputDescriptor>, outputs: Vec<bitcoin::transaction::TxOut>, change_destination_script: bitcoin::script::ScriptBuf, feerate_sat_per_1000_weight: u32, locktime: Option<bitcoin::locktime::absolute::LockTime>) -> Result<bitcoin::transaction::Transaction, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of OutputSpender,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct OutputSpenderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn OutputSpender>,
}
/// Transparent view through which [`OutputSpenderAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct OutputSpenderAdapterRef(OutputSpenderAdapter);
impl core::ops::Deref for OutputSpenderAdapter {
	type Target = OutputSpenderAdapterRef;
	fn deref(&self) -> &OutputSpenderAdapterRef {
		// SAFETY: OutputSpenderAdapterRef is a repr(transparent) wrapper around OutputSpenderAdapter
		unsafe { &*(self as *const OutputSpenderAdapter as *const OutputSpenderAdapterRef) }
	}
}
impl Clone for OutputSpenderAdapterRef {
	fn clone(&self) -> Self { OutputSpenderAdapterRef(self.0.clone()) }
}
impl lightning::sign::OutputSpender for OutputSpenderAdapterRef {
	fn spend_spendable_outputs(&self, descriptors: &[&lightning::sign::SpendableOutputDescriptor], outputs: Vec<bitcoin::transaction::TxOut>, change_destination_script: bitcoin::script::ScriptBuf, feerate_sat_per_1000_weight: u32, locktime: Option<bitcoin::locktime::absolute::LockTime>, secp_ctx: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>) -> Result<bitcoin::transaction::Transaction, ()> {
		let mut ret = self.0.inner.spend_spendable_outputs(descriptors.iter().map(|inner_val| crate::lightning::sign::SpendableOutputDescriptor::from_native((*inner_val))).collect(), outputs.into_iter().map(|inner_ret| inner_ret).collect(), change_destination_script, feerate_sat_per_1000_weight, locktime.map(|inner_ret| inner_ret));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}

/// A trait that can return signer instances for individual channels.
///
/// Instantiations of this trait should generally be shared by reference across the lightning
/// node's components. E.g., it would be unsafe to provide a different [`SignerProvider`] to
/// [`ChannelManager`] vs [`MonitorUpdatingPersister`].
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
/// [`MonitorUpdatingPersister`]: crate::util::persist::MonitorUpdatingPersister
#[uniffi::export(with_foreign)]
pub trait SignerProvider: Send + Sync {
	/// Generates a unique `channel_keys_id` that can be used to obtain a [`Self::EcdsaSigner`] through
	/// [`SignerProvider::derive_channel_signer`]. The `user_channel_id` is provided to allow
	/// implementations of [`SignerProvider`] to maintain a mapping between itself and the generated
	/// `channel_keys_id`.
	///
	/// This method must return a different value each time it is called.
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> crate::custom_types::Bytes32;
	/// Derives the private key material backing a `Signer`.
	///
	/// To derive a new `Signer`, a fresh `channel_keys_id` should be obtained through
	/// [`SignerProvider::generate_channel_keys_id`]. Otherwise, an existing `Signer` can be
	/// re-derived from its `channel_keys_id`, which can be obtained through its trait method
	/// [`ChannelSigner::channel_keys_id`].
	fn derive_channel_signer(&self, channel_keys_id: crate::custom_types::Bytes32) -> std::sync::Arc<dyn crate::lightning::sign::ecdsa::EcdsaChannelSigner>;
	/// Get a script pubkey which we send funds to when claiming on-chain contestable outputs.
	///
	/// If this function returns an error, this will result in a channel failing to open.
	///
	/// This method should return a different value each time it is called, to avoid linking
	/// on-chain funds across channels as controlled to the same user. `channel_keys_id` may be
	/// used to derive a unique value for each channel.
	fn get_destination_script(&self, channel_keys_id: crate::custom_types::Bytes32) -> Result<bitcoin::script::ScriptBuf, crate::UnitError>;
	/// Get a script pubkey which we will send funds to when closing a channel.
	///
	/// If this function returns an error, this will result in a channel failing to open or close.
	/// In the event of a failure when the counterparty is initiating a close, this can result in a
	/// channel force close.
	///
	/// This method should return a different value each time it is called, to avoid linking
	/// on-chain funds across channels as controlled to the same user.
	fn get_shutdown_scriptpubkey(&self) -> Result<std::sync::Arc<crate::lightning::ln::script::ShutdownScript>, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of SignerProvider,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct SignerProviderAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn SignerProvider>,
}
/// Transparent view through which [`SignerProviderAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct SignerProviderAdapterRef(SignerProviderAdapter);
impl core::ops::Deref for SignerProviderAdapter {
	type Target = SignerProviderAdapterRef;
	fn deref(&self) -> &SignerProviderAdapterRef {
		// SAFETY: SignerProviderAdapterRef is a repr(transparent) wrapper around SignerProviderAdapter
		unsafe { &*(self as *const SignerProviderAdapter as *const SignerProviderAdapterRef) }
	}
}
impl Clone for SignerProviderAdapterRef {
	fn clone(&self) -> Self { SignerProviderAdapterRef(self.0.clone()) }
}
impl lightning::sign::SignerProvider for SignerProviderAdapterRef {
	type EcdsaSigner = crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter;
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> [u8; 32] {
		let mut ret = self.0.inner.generate_channel_keys_id(inbound, user_channel_id);
		ret.0
	}
	fn derive_channel_signer(&self, channel_keys_id: [u8; 32]) -> crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter {
		let mut ret = self.0.inner.derive_channel_signer(crate::custom_types::Bytes32(channel_keys_id));
		crate::lightning::sign::ecdsa::EcdsaChannelSignerAdapter { inner: ret }
	}
	fn get_destination_script(&self, channel_keys_id: [u8; 32]) -> Result<bitcoin::script::ScriptBuf, ()> {
		let mut ret = self.0.inner.get_destination_script(crate::custom_types::Bytes32(channel_keys_id));
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
	fn get_shutdown_scriptpubkey(&self) -> Result<lightning::ln::script::ShutdownScript, ()> {
		let mut ret = self.0.inner.get_shutdown_scriptpubkey();
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(crate::UnitError::Unit) => Err(()),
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
	fn get_change_destination_script(&self) -> Result<bitcoin::script::ScriptBuf, crate::UnitError>;
}

/// A holder for a (possibly foreign-language) implementation of ChangeDestinationSourceSync,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct ChangeDestinationSourceSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn ChangeDestinationSourceSync>,
}
/// Transparent view through which [`ChangeDestinationSourceSyncAdapter`] implements the native trait for
/// parameters bounded via `Deref`.
#[repr(transparent)]
pub struct ChangeDestinationSourceSyncAdapterRef(ChangeDestinationSourceSyncAdapter);
impl core::ops::Deref for ChangeDestinationSourceSyncAdapter {
	type Target = ChangeDestinationSourceSyncAdapterRef;
	fn deref(&self) -> &ChangeDestinationSourceSyncAdapterRef {
		// SAFETY: ChangeDestinationSourceSyncAdapterRef is a repr(transparent) wrapper around ChangeDestinationSourceSyncAdapter
		unsafe { &*(self as *const ChangeDestinationSourceSyncAdapter as *const ChangeDestinationSourceSyncAdapterRef) }
	}
}
impl Clone for ChangeDestinationSourceSyncAdapterRef {
	fn clone(&self) -> Self { ChangeDestinationSourceSyncAdapterRef(self.0.clone()) }
}
impl lightning::sign::ChangeDestinationSourceSync for ChangeDestinationSourceSyncAdapterRef {
	fn get_change_destination_script(&self) -> Result<bitcoin::script::ScriptBuf, ()> {
		let mut ret = self.0.inner.get_change_destination_script();
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
		}
	}
}
impl lightning::sign::ChangeDestinationSourceSync for ChangeDestinationSourceSyncAdapter {
	fn get_change_destination_script(&self) -> Result<bitcoin::script::ScriptBuf, ()> {
		let mut ret = self.inner.get_change_destination_script();
		match ret {
			Ok(res) => Ok(res),
			Err(crate::UnitError::Unit) => Err(()),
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
	pub(crate) inner: std::sync::Arc<lightning::sign::ChangeDestinationSourceSyncWrapper<crate::lightning::sign::ChangeDestinationSourceSyncAdapter>>,
}
#[uniffi::export]
impl ChangeDestinationSourceSyncWrapper {
	/// Creates a new [`ChangeDestinationSourceSyncWrapper`].
	#[uniffi::constructor]
	pub fn new(source: std::sync::Arc<dyn crate::lightning::sign::ChangeDestinationSourceSync>) -> Self {
		let mut ret = <lightning::sign::ChangeDestinationSourceSyncWrapper<crate::lightning::sign::ChangeDestinationSourceSyncAdapter>>::new(crate::lightning::sign::ChangeDestinationSourceSyncAdapter { inner: source });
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
#[uniffi::export(Eq)]
pub struct InMemorySigner {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::InMemorySigner>,
}
impl core::cmp::PartialEq for InMemorySigner {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl InMemorySigner {
	/// Holder secret key for blinded revocation pubkey.
	pub fn get_revocation_base_key(&self) -> bitcoin::secp256k1::SecretKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).revocation_base_key;
		Clone::clone(inner_val)
	}
	/// Holder secret key for blinded revocation pubkey.
	pub fn set_revocation_base_key(&self, val: bitcoin::secp256k1::SecretKey) {
		self.inner.write().unwrap().revocation_base_key = val;
	}
	/// Holder secret key used in an HTLC transaction.
	pub fn get_delayed_payment_base_key(&self) -> bitcoin::secp256k1::SecretKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).delayed_payment_base_key;
		Clone::clone(inner_val)
	}
	/// Holder secret key used in an HTLC transaction.
	pub fn set_delayed_payment_base_key(&self, val: bitcoin::secp256k1::SecretKey) {
		self.inner.write().unwrap().delayed_payment_base_key = val;
	}
	/// Holder HTLC secret key used in commitment transaction HTLC outputs.
	pub fn get_htlc_base_key(&self) -> bitcoin::secp256k1::SecretKey {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).htlc_base_key;
		Clone::clone(inner_val)
	}
	/// Holder HTLC secret key used in commitment transaction HTLC outputs.
	pub fn set_htlc_base_key(&self, val: bitcoin::secp256k1::SecretKey) {
		self.inner.write().unwrap().htlc_base_key = val;
	}
	/// Commitment seed.
	pub fn get_commitment_seed(&self) -> crate::custom_types::Bytes32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).commitment_seed;
		crate::custom_types::Bytes32(*inner_val)
	}
	/// Commitment seed.
	pub fn set_commitment_seed(&self, val: crate::custom_types::Bytes32) {
		self.inner.write().unwrap().commitment_seed = val.0;
	}
	/// Creates a copy of this InMemorySigner: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Holder secret key in the 2-of-2 multisig script of a channel. This key also backs the
	/// holder's anchor output in a commitment transaction, if one is present.
	pub fn funding_key(&self, splice_parent_funding_txid: Option<bitcoin::hash_types::Txid>) -> bitcoin::secp256k1::SecretKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.funding_key(splice_parent_funding_txid.map(|inner_arg| inner_arg));
		ret
	}
	/// Sign the single input of `spend_tx` at index `input_idx`, which spends the output described
	/// by `descriptor`, returning the witness stack for the input.
	///
	/// Returns an error if the input at `input_idx` does not exist, has a non-empty `script_sig`,
	/// is not spending the outpoint described by [`descriptor.outpoint`],
	/// or if an output descriptor `script_pubkey` does not match the one we can spend.
	///
	/// [`descriptor.outpoint`]: StaticPaymentOutputDescriptor::outpoint
	pub fn sign_counterparty_payment_input(&self, spend_tx: bitcoin::transaction::Transaction, input_idx: u64, descriptor: std::sync::Arc<crate::lightning::sign::StaticPaymentOutputDescriptor>) -> Result<bitcoin::Witness, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.sign_counterparty_payment_input(&spend_tx, input_idx as usize, &*descriptor.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	/// Sign the single input of `spend_tx` at index `input_idx` which spends the output
	/// described by `descriptor`, returning the witness stack for the input.
	///
	/// Returns an error if the input at `input_idx` does not exist, has a non-empty `script_sig`,
	/// is not spending the outpoint described by [`descriptor.outpoint`], does not have a
	/// sequence set to [`descriptor.to_self_delay`], or if an output descriptor
	/// `script_pubkey` does not match the one we can spend.
	///
	/// [`descriptor.outpoint`]: DelayedPaymentOutputDescriptor::outpoint
	/// [`descriptor.to_self_delay`]: DelayedPaymentOutputDescriptor::to_self_delay
	pub fn sign_dynamic_p2wsh_input(&self, spend_tx: bitcoin::transaction::Transaction, input_idx: u64, descriptor: std::sync::Arc<crate::lightning::sign::DelayedPaymentOutputDescriptor>) -> Result<bitcoin::Witness, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.sign_dynamic_p2wsh_input(&spend_tx, input_idx as usize, &*descriptor.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_entropy_source view below)
impl crate::lightning::sign::EntropySource for InMemorySigner {
	fn get_secure_random_bytes(&self) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&*self.inner.read().unwrap());
		crate::custom_types::Bytes32(ret)
	}
}

// (Reached by foreign code through the as_channel_signer view below)
impl crate::lightning::sign::ChannelSigner for InMemorySigner {
	fn get_per_commitment_point(&self, idx: u64) -> Result<bitcoin::secp256k1::PublicKey, crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::get_per_commitment_point(&*self.inner.read().unwrap(), idx, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn release_commitment_secret(&self, idx: u64) -> Result<crate::custom_types::Bytes32, crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::release_commitment_secret(&*self.inner.read().unwrap(), idx);
		match ret {
			Ok(res) => Ok(crate::custom_types::Bytes32(res)),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn validate_holder_commitment(&self, holder_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::validate_holder_commitment(&*self.inner.read().unwrap(), &*holder_tx.inner.read().unwrap(), outbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn validate_counterparty_revocation(&self, idx: u64, secret: bitcoin::secp256k1::SecretKey) -> Result<(), crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::validate_counterparty_revocation(&*self.inner.read().unwrap(), idx, &secret);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let mut ret = lightning::sign::ChannelSigner::pubkeys(&*self.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(ret) })
	}
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid) -> bitcoin::secp256k1::PublicKey {
		let mut ret = lightning::sign::ChannelSigner::new_funding_pubkey(&*self.inner.read().unwrap(), splice_parent_funding_txid, &bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	fn channel_keys_id(&self) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::ChannelSigner::channel_keys_id(&*self.inner.read().unwrap());
		crate::custom_types::Bytes32(ret)
	}
}

// (Reached by foreign code through the as_ecdsa_channel_signer view below)
impl crate::lightning::sign::ecdsa::EcdsaChannelSigner for InMemorySigner {
	fn get_per_commitment_point(&self, idx: u64) -> Result<bitcoin::secp256k1::PublicKey, crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::get_per_commitment_point(&*self.inner.read().unwrap(), idx, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn release_commitment_secret(&self, idx: u64) -> Result<crate::custom_types::Bytes32, crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::release_commitment_secret(&*self.inner.read().unwrap(), idx);
		match ret {
			Ok(res) => Ok(crate::custom_types::Bytes32(res)),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn validate_holder_commitment(&self, holder_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<(), crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::validate_holder_commitment(&*self.inner.read().unwrap(), &*holder_tx.inner.read().unwrap(), outbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn validate_counterparty_revocation(&self, idx: u64, secret: bitcoin::secp256k1::SecretKey) -> Result<(), crate::UnitError> {
		let mut ret = lightning::sign::ChannelSigner::validate_counterparty_revocation(&*self.inner.read().unwrap(), idx, &secret);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn pubkeys(&self) -> std::sync::Arc<crate::lightning::ln::chan_utils::ChannelPublicKeys> {
		let mut ret = lightning::sign::ChannelSigner::pubkeys(&*self.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		std::sync::Arc::new(crate::lightning::ln::chan_utils::ChannelPublicKeys { inner: std::sync::RwLock::new(ret) })
	}
	fn new_funding_pubkey(&self, splice_parent_funding_txid: bitcoin::hash_types::Txid) -> bitcoin::secp256k1::PublicKey {
		let mut ret = lightning::sign::ChannelSigner::new_funding_pubkey(&*self.inner.read().unwrap(), splice_parent_funding_txid, &bitcoin::secp256k1::global::SECP256K1);
		ret
	}
	fn channel_keys_id(&self) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::ChannelSigner::channel_keys_id(&*self.inner.read().unwrap());
		crate::custom_types::Bytes32(ret)
	}
	fn sign_counterparty_commitment(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, commitment_tx: std::sync::Arc<crate::lightning::ln::chan_utils::CommitmentTransaction>, inbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>, outbound_htlc_preimages: Vec<lightning_types::payment::PaymentPreimage>) -> Result<crate::tuples::TupleECDSASignatureVecECDSASignature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_commitment(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &**commitment_tx.inner.read().unwrap(), inbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect(), outbound_htlc_preimages.into_iter().map(|inner_arg| inner_arg).collect(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok({ let (orig_a, orig_b) = res; crate::tuples::TupleECDSASignatureVecECDSASignature { a: orig_a, b: orig_b.into_iter().map(|inner_ret| inner_ret).collect(), } }),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_holder_commitment(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, commitment_tx: std::sync::Arc<crate::lightning::ln::chan_utils::HolderCommitmentTransaction>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_commitment(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &*commitment_tx.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_justice_revoked_output(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, justice_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_key: bitcoin::secp256k1::SecretKey) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_output(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &justice_tx, input as usize, amount, &per_commitment_key, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_justice_revoked_htlc(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, justice_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_key: bitcoin::secp256k1::SecretKey, htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_justice_revoked_htlc(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &justice_tx, input as usize, amount, &per_commitment_key, &*htlc.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_holder_htlc_transaction(&self, htlc_tx: bitcoin::transaction::Transaction, input: u64, htlc_descriptor: std::sync::Arc<crate::lightning::sign::HTLCDescriptor>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_htlc_transaction(&*self.inner.read().unwrap(), &htlc_tx, input as usize, &*htlc_descriptor.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_counterparty_htlc_transaction(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, htlc_tx: bitcoin::transaction::Transaction, input: u64, amount: u64, per_commitment_point: bitcoin::secp256k1::PublicKey, htlc: std::sync::Arc<crate::lightning::ln::chan_utils::HTLCOutputInCommitment>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_counterparty_htlc_transaction(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &htlc_tx, input as usize, amount, &per_commitment_point, &*htlc.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_closing_transaction(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, closing_tx: std::sync::Arc<crate::lightning::ln::chan_utils::ClosingTransaction>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_closing_transaction(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &**closing_tx.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_holder_keyed_anchor_input(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, anchor_tx: bitcoin::transaction::Transaction, input: u64) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_holder_keyed_anchor_input(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &anchor_tx, input as usize, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_channel_announcement_with_funding_key(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, msg: std::sync::Arc<crate::lightning::ln::msgs::UnsignedChannelAnnouncement>) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_channel_announcement_with_funding_key(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &*msg.inner.read().unwrap(), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_splice_shared_input(&self, channel_parameters: std::sync::Arc<crate::lightning::ln::chan_utils::ChannelTransactionParameters>, tx: bitcoin::transaction::Transaction, input_index: u64) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let mut ret = lightning::sign::ecdsa::EcdsaChannelSigner::sign_splice_shared_input(&*self.inner.read().unwrap(), &**channel_parameters.inner.read().unwrap(), &tx, input_index as usize, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

#[uniffi::export]
impl InMemorySigner {
	/// This InMemorySigner as an implementation of EntropySource (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_entropy_source(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::EntropySource> {
		self
	}
	/// This InMemorySigner as an implementation of ChannelSigner (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_channel_signer(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::ChannelSigner> {
		self
	}
	/// This InMemorySigner as an implementation of EcdsaChannelSigner (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_ecdsa_channel_signer(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::ecdsa::EcdsaChannelSigner> {
		self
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
	pub(crate) inner: std::sync::RwLock<lightning::sign::KeysManager>,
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
	pub fn new(seed: crate::custom_types::Bytes32, starting_time_secs: u64, starting_time_nanos: u32, v2_remote_key_derivation: bool) -> Self {
		let mut ret = <lightning::sign::KeysManager>::new(&(seed.0), starting_time_secs, starting_time_nanos, v2_remote_key_derivation);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Gets the \"node_id\" secret key used to sign gossip announcements, decode onion data, etc.
	pub fn get_node_secret_key(&self) -> bitcoin::secp256k1::SecretKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_node_secret_key();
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
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.possible_v2_counterparty_closed_balance_spks(&bitcoin::secp256k1::global::SECP256K1);
		ret.into_iter().map(|inner_ret| inner_ret).collect()
	}
	/// Derive an old [`EcdsaChannelSigner`] containing per-channel secrets based on a key derivation parameters.
	pub fn derive_channel_keys(&self, params: crate::custom_types::Bytes32) -> std::sync::Arc<crate::lightning::sign::InMemorySigner> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.derive_channel_keys(&(params.0));
		std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: std::sync::RwLock::new(ret) })
	}
	/// Signs the given [`Psbt`] which spends the given [`SpendableOutputDescriptor`]s.
	/// The resulting inputs will be finalized and the PSBT will be ready for broadcast if there
	/// are no other inputs that need signing.
	///
	/// Returns `Err(())` if the PSBT is missing a descriptor or if we fail to sign.
	///
	/// May panic if the [`SpendableOutputDescriptor`]s were not generated by channels which used
	/// this [`KeysManager`] or one of the [`InMemorySigner`] created by this [`KeysManager`].
	pub fn sign_spendable_outputs_psbt(&self, descriptors: Vec<crate::lightning::sign::SpendableOutputDescriptor>, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::psbt::Psbt, crate::UnitError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.sign_spendable_outputs_psbt(&descriptors.into_iter().map(|inner_arg| inner_arg.into_native()).collect::<Vec<_>>().iter().collect::<Vec<_>>()[..], psbt, &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_entropy_source view below)
impl crate::lightning::sign::EntropySource for KeysManager {
	fn get_secure_random_bytes(&self) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&*self.inner.read().unwrap());
		crate::custom_types::Bytes32(ret)
	}
}

// (Reached by foreign code through the as_node_signer view below)
impl crate::lightning::sign::NodeSigner for KeysManager {
	fn get_expanded_key(&self) -> std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey> {
		let mut ret = lightning::sign::NodeSigner::get_expanded_key(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: std::sync::RwLock::new(ret) })
	}
	fn get_peer_storage_key(&self) -> std::sync::Arc<crate::lightning::sign::PeerStorageKey> {
		let mut ret = lightning::sign::NodeSigner::get_peer_storage_key(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning::sign::PeerStorageKey { inner: std::sync::RwLock::new(ret) })
	}
	fn get_receive_auth_key(&self) -> std::sync::Arc<crate::lightning::sign::ReceiveAuthKey> {
		let mut ret = lightning::sign::NodeSigner::get_receive_auth_key(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: std::sync::RwLock::new(ret) })
	}
	fn get_node_id(&self, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::get_node_id(&*self.inner.read().unwrap(), recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn ecdh(&self, recipient: crate::lightning::sign::Recipient, other_key: bitcoin::secp256k1::PublicKey, tweak: Option<bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::ecdh(&*self.inner.read().unwrap(), recipient.into_native(), &other_key, tweak.as_ref());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_invoice(&self, invoice: std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice>, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::sign_invoice(&*self.inner.read().unwrap(), &*invoice.inner.read().unwrap(), recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::sign_bolt12_invoice(&*self.inner.read().unwrap(), &*invoice.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_gossip_message(&self, msg: crate::lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let owned_msg = msg.into_native_owned();
		let mut ret = lightning::sign::NodeSigner::sign_gossip_message(&*self.inner.read().unwrap(), owned_msg.as_native());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_message(&self, msg: Vec<u8>) -> Result<String, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::sign_message(&*self.inner.read().unwrap(), &msg.into_iter().map(|inner_arg| inner_arg).collect::<Vec<_>>()[..]);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_output_spender view below)
impl crate::lightning::sign::OutputSpender for KeysManager {
	fn spend_spendable_outputs(&self, descriptors: Vec<crate::lightning::sign::SpendableOutputDescriptor>, outputs: Vec<bitcoin::transaction::TxOut>, change_destination_script: bitcoin::script::ScriptBuf, feerate_sat_per_1000_weight: u32, locktime: Option<bitcoin::locktime::absolute::LockTime>) -> Result<bitcoin::transaction::Transaction, crate::UnitError> {
		let mut ret = lightning::sign::OutputSpender::spend_spendable_outputs(&*self.inner.read().unwrap(), &descriptors.into_iter().map(|inner_arg| inner_arg.into_native()).collect::<Vec<_>>().iter().collect::<Vec<_>>()[..], outputs.into_iter().map(|inner_arg| inner_arg).collect(), change_destination_script, feerate_sat_per_1000_weight, locktime.map(|inner_arg| inner_arg), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_signer_provider view below)
impl crate::lightning::sign::SignerProvider for KeysManager {
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::SignerProvider::generate_channel_keys_id(&*self.inner.read().unwrap(), inbound, user_channel_id);
		crate::custom_types::Bytes32(ret)
	}
	fn derive_channel_signer(&self, channel_keys_id: crate::custom_types::Bytes32) -> std::sync::Arc<dyn crate::lightning::sign::ecdsa::EcdsaChannelSigner> {
		let mut ret = lightning::sign::SignerProvider::derive_channel_signer(&*self.inner.read().unwrap(), channel_keys_id.0);
		std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: std::sync::RwLock::new(ret) }) as std::sync::Arc<dyn crate::lightning::sign::ecdsa::EcdsaChannelSigner>
	}
	fn get_destination_script(&self, channel_keys_id: crate::custom_types::Bytes32) -> Result<bitcoin::script::ScriptBuf, crate::UnitError> {
		let mut ret = lightning::sign::SignerProvider::get_destination_script(&*self.inner.read().unwrap(), channel_keys_id.0);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn get_shutdown_scriptpubkey(&self) -> Result<std::sync::Arc<crate::lightning::ln::script::ShutdownScript>, crate::UnitError> {
		let mut ret = lightning::sign::SignerProvider::get_shutdown_scriptpubkey(&*self.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::script::ShutdownScript { inner: std::sync::RwLock::new(res) })),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

#[uniffi::export]
impl KeysManager {
	/// This KeysManager as an implementation of EntropySource (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_entropy_source(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::EntropySource> {
		self
	}
	/// This KeysManager as an implementation of NodeSigner (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_node_signer(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::NodeSigner> {
		self
	}
	/// This KeysManager as an implementation of OutputSpender (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_output_spender(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::OutputSpender> {
		self
	}
	/// This KeysManager as an implementation of SignerProvider (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_signer_provider(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::SignerProvider> {
		self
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
	pub(crate) inner: std::sync::RwLock<lightning::sign::PhantomKeysManager>,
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
	pub fn new(seed: crate::custom_types::Bytes32, starting_time_secs: u64, starting_time_nanos: u32, cross_node_seed: crate::custom_types::Bytes32, v2_remote_key_derivation: bool) -> Self {
		let mut ret = <lightning::sign::PhantomKeysManager>::new(&(seed.0), starting_time_secs, starting_time_nanos, &(cross_node_seed.0), v2_remote_key_derivation);
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// See [`KeysManager::derive_channel_keys`] for documentation on this method.
	pub fn derive_channel_keys(&self, params: crate::custom_types::Bytes32) -> std::sync::Arc<crate::lightning::sign::InMemorySigner> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.derive_channel_keys(&(params.0));
		std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: std::sync::RwLock::new(ret) })
	}
	/// Gets the \"node_id\" secret key used to sign gossip announcements, decode onion data, etc.
	pub fn get_node_secret_key(&self) -> bitcoin::secp256k1::SecretKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_node_secret_key();
		ret
	}
	/// Gets the \"node_id\" secret key of the phantom node used to sign invoices, decode the
	/// last-hop onion data, etc.
	pub fn get_phantom_node_secret_key(&self) -> bitcoin::secp256k1::SecretKey {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.get_phantom_node_secret_key();
		ret
	}
}

// (Reached by foreign code through the as_entropy_source view below)
impl crate::lightning::sign::EntropySource for PhantomKeysManager {
	fn get_secure_random_bytes(&self) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&*self.inner.read().unwrap());
		crate::custom_types::Bytes32(ret)
	}
}

// (Reached by foreign code through the as_node_signer view below)
impl crate::lightning::sign::NodeSigner for PhantomKeysManager {
	fn get_expanded_key(&self) -> std::sync::Arc<crate::lightning::ln::inbound_payment::ExpandedKey> {
		let mut ret = lightning::sign::NodeSigner::get_expanded_key(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning::ln::inbound_payment::ExpandedKey { inner: std::sync::RwLock::new(ret) })
	}
	fn get_peer_storage_key(&self) -> std::sync::Arc<crate::lightning::sign::PeerStorageKey> {
		let mut ret = lightning::sign::NodeSigner::get_peer_storage_key(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning::sign::PeerStorageKey { inner: std::sync::RwLock::new(ret) })
	}
	fn get_receive_auth_key(&self) -> std::sync::Arc<crate::lightning::sign::ReceiveAuthKey> {
		let mut ret = lightning::sign::NodeSigner::get_receive_auth_key(&*self.inner.read().unwrap());
		std::sync::Arc::new(crate::lightning::sign::ReceiveAuthKey { inner: std::sync::RwLock::new(ret) })
	}
	fn get_node_id(&self, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::PublicKey, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::get_node_id(&*self.inner.read().unwrap(), recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn ecdh(&self, recipient: crate::lightning::sign::Recipient, other_key: bitcoin::secp256k1::PublicKey, tweak: Option<bitcoin::secp256k1::Scalar>) -> Result<bitcoin::secp256k1::ecdh::SharedSecret, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::ecdh(&*self.inner.read().unwrap(), recipient.into_native(), &other_key, tweak.as_ref());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_invoice(&self, invoice: std::sync::Arc<crate::lightning_invoice::RawBolt11Invoice>, recipient: crate::lightning::sign::Recipient) -> Result<bitcoin::secp256k1::ecdsa::RecoverableSignature, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::sign_invoice(&*self.inner.read().unwrap(), &*invoice.inner.read().unwrap(), recipient.into_native());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_bolt12_invoice(&self, invoice: std::sync::Arc<crate::lightning::offers::invoice::UnsignedBolt12Invoice>) -> Result<bitcoin::secp256k1::schnorr::Signature, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::sign_bolt12_invoice(&*self.inner.read().unwrap(), &*invoice.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_gossip_message(&self, msg: crate::lightning::ln::msgs::UnsignedGossipMessage) -> Result<bitcoin::secp256k1::ecdsa::Signature, crate::UnitError> {
		let owned_msg = msg.into_native_owned();
		let mut ret = lightning::sign::NodeSigner::sign_gossip_message(&*self.inner.read().unwrap(), owned_msg.as_native());
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn sign_message(&self, msg: Vec<u8>) -> Result<String, crate::UnitError> {
		let mut ret = lightning::sign::NodeSigner::sign_message(&*self.inner.read().unwrap(), &msg.into_iter().map(|inner_arg| inner_arg).collect::<Vec<_>>()[..]);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_output_spender view below)
impl crate::lightning::sign::OutputSpender for PhantomKeysManager {
	fn spend_spendable_outputs(&self, descriptors: Vec<crate::lightning::sign::SpendableOutputDescriptor>, outputs: Vec<bitcoin::transaction::TxOut>, change_destination_script: bitcoin::script::ScriptBuf, feerate_sat_per_1000_weight: u32, locktime: Option<bitcoin::locktime::absolute::LockTime>) -> Result<bitcoin::transaction::Transaction, crate::UnitError> {
		let mut ret = lightning::sign::OutputSpender::spend_spendable_outputs(&*self.inner.read().unwrap(), &descriptors.into_iter().map(|inner_arg| inner_arg.into_native()).collect::<Vec<_>>().iter().collect::<Vec<_>>()[..], outputs.into_iter().map(|inner_arg| inner_arg).collect(), change_destination_script, feerate_sat_per_1000_weight, locktime.map(|inner_arg| inner_arg), &bitcoin::secp256k1::global::SECP256K1);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

// (Reached by foreign code through the as_signer_provider view below)
impl crate::lightning::sign::SignerProvider for PhantomKeysManager {
	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::SignerProvider::generate_channel_keys_id(&*self.inner.read().unwrap(), inbound, user_channel_id);
		crate::custom_types::Bytes32(ret)
	}
	fn derive_channel_signer(&self, channel_keys_id: crate::custom_types::Bytes32) -> std::sync::Arc<dyn crate::lightning::sign::ecdsa::EcdsaChannelSigner> {
		let mut ret = lightning::sign::SignerProvider::derive_channel_signer(&*self.inner.read().unwrap(), channel_keys_id.0);
		std::sync::Arc::new(crate::lightning::sign::InMemorySigner { inner: std::sync::RwLock::new(ret) }) as std::sync::Arc<dyn crate::lightning::sign::ecdsa::EcdsaChannelSigner>
	}
	fn get_destination_script(&self, channel_keys_id: crate::custom_types::Bytes32) -> Result<bitcoin::script::ScriptBuf, crate::UnitError> {
		let mut ret = lightning::sign::SignerProvider::get_destination_script(&*self.inner.read().unwrap(), channel_keys_id.0);
		match ret {
			Ok(res) => Ok(res),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
	fn get_shutdown_scriptpubkey(&self) -> Result<std::sync::Arc<crate::lightning::ln::script::ShutdownScript>, crate::UnitError> {
		let mut ret = lightning::sign::SignerProvider::get_shutdown_scriptpubkey(&*self.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::script::ShutdownScript { inner: std::sync::RwLock::new(res) })),
			Err(()) => Err(crate::UnitError::Unit),
		}
	}
}

#[uniffi::export]
impl PhantomKeysManager {
	/// This PhantomKeysManager as an implementation of EntropySource (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_entropy_source(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::EntropySource> {
		self
	}
	/// This PhantomKeysManager as an implementation of NodeSigner (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_node_signer(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::NodeSigner> {
		self
	}
	/// This PhantomKeysManager as an implementation of OutputSpender (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_output_spender(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::OutputSpender> {
		self
	}
	/// This PhantomKeysManager as an implementation of SignerProvider (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_signer_provider(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::SignerProvider> {
		self
	}
}

/// An implementation of [`EntropySource`] using ChaCha20.
#[derive(uniffi::Object)]
pub struct RandomBytes {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::sign::RandomBytes>,
}
#[uniffi::export]
impl RandomBytes {
	/// Creates a new instance using the given seed.
	#[uniffi::constructor]
	pub fn new(seed: crate::custom_types::Bytes32) -> Self {
		let mut ret = <lightning::sign::RandomBytes>::new(seed.0);
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

// (Reached by foreign code through the as_entropy_source view below)
impl crate::lightning::sign::EntropySource for RandomBytes {
	fn get_secure_random_bytes(&self) -> crate::custom_types::Bytes32 {
		let mut ret = lightning::sign::EntropySource::get_secure_random_bytes(&*self.inner.read().unwrap());
		crate::custom_types::Bytes32(ret)
	}
}

#[uniffi::export]
impl RandomBytes {
	/// This RandomBytes as an implementation of EntropySource (its native implementation of the trait),
	/// usable wherever one is expected. The view's methods are the trait's.
	pub fn as_entropy_source(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn crate::lightning::sign::EntropySource> {
		self
	}
}
