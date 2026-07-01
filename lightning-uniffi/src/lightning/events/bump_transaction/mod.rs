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
	pub(crate) inner: lightning::events::bump_transaction::AnchorDescriptor,
}
#[uniffi::export]
impl AnchorDescriptor {
	/// The parameters required to derive the signer for the anchor input.
	pub fn get_channel_derivation_parameters(&self) -> std::sync::Arc<crate::lightning::sign::ChannelDerivationParameters> {
		let inner_val = &self.inner.channel_derivation_parameters;
		std::sync::Arc::new(crate::lightning::sign::ChannelDerivationParameters { inner: Clone::clone(inner_val) })
	}
}

/// Represents the different types of transactions, originating from LDK, to be bumped.
#[derive(uniffi::Object)]
pub struct BumpTransactionEvent {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::bump_transaction::BumpTransactionEvent,
}

/// An input that must be included in a transaction when performing coin selection through
/// [`CoinSelectionSource::select_confirmed_utxos`]. It is guaranteed to be a SegWit input, so it
/// must have an empty [`TxIn::script_sig`] when spent.
#[derive(uniffi::Object)]
pub struct Input {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::bump_transaction::Input,
}
#[uniffi::export]
impl Input {
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and
	/// [`TxIn::witness`], each with their lengths included, required to satisfy the output's
	/// script.
	pub fn get_satisfaction_weight(&self) -> u64 {
		let inner_val = &self.inner.satisfaction_weight;
		*inner_val
	}
}

/// An unspent transaction output that is available to spend resulting from a successful
/// [`CoinSelection`] attempt.
#[derive(uniffi::Object)]
pub struct Utxo {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::bump_transaction::Utxo,
}
#[uniffi::export]
impl Utxo {
	/// Serialize the Utxo object into a byte array which can be read by Utxo::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a Utxo from a byte array, created by Utxo::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::events::bump_transaction::Utxo as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Utxo { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The upper-bound weight consumed by the input's full [`TxIn::script_sig`] and [`TxIn::witness`], each
	/// with their lengths included, required to satisfy the output's script. The weight consumed by
	/// the input's `script_sig` must account for [`WITNESS_SCALE_FACTOR`].
	pub fn get_satisfaction_weight(&self) -> u64 {
		let inner_val = &self.inner.satisfaction_weight;
		*inner_val
	}
}

/// The result of a successful coin selection attempt for a transaction requiring additional UTXOs
/// to cover its fees.
#[derive(uniffi::Object)]
pub struct CoinSelection {
	/// The underlying native Rust object
	pub(crate) inner: lightning::events::bump_transaction::CoinSelection,
}
#[uniffi::export]
impl CoinSelection {
	/// The set of UTXOs (with at least 1 confirmation) to spend and use within a transaction
	/// requiring additional fees.
	pub fn get_confirmed_utxos(&self) -> Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Utxo>> {
		let inner_val = &self.inner.confirmed_utxos;
		inner_val.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::events::bump_transaction::Utxo { inner: Clone::clone(inner_val) })).collect()
	}
}
