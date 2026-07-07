// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! This module provides synchronous wrappers around [`BumpTransactionEventHandler`] and related types.

/// An alternative to [`CoinSelectionSourceSync`] that can be implemented and used along
/// [`WalletSync`] to provide a default implementation to [`CoinSelectionSourceSync`].
///
/// For an asynchronous version of this trait, see [`WalletSource`].
#[uniffi::export(with_foreign)]
pub trait WalletSourceSync: Send + Sync {
	/// Returns all UTXOs, with at least 1 confirmation each, that are available to spend.
	fn list_confirmed_utxos(&self) -> Result<Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Utxo>>, crate::LdkError>;
	/// Returns a script to use for change above dust resulting from a successful coin selection
	/// attempt.
	fn get_change_script(&self) -> Result<bitcoin::script::ScriptBuf, crate::LdkError>;
	/// Signs and provides the full [`TxIn::script_sig`] and [`TxIn::witness`] for all inputs within
	/// the transaction known to the wallet (i.e., any provided via
	/// [`WalletSource::list_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	///
	/// [`TxIn::script_sig`]: bitcoin::TxIn::script_sig
	/// [`TxIn::witness`]: bitcoin::TxIn::witness
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of WalletSourceSync,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct WalletSourceSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn WalletSourceSync>,
}
impl lightning::events::bump_transaction::sync::WalletSourceSync for WalletSourceSyncAdapter {
	fn list_confirmed_utxos(&self) -> Result<Vec<lightning::events::bump_transaction::Utxo>, ()> {
		let mut ret = self.inner.list_confirmed_utxos();
		match ret {
			Ok(res) => Ok(res.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect()),
			Err(_) => Err(()),
		}
	}
	fn get_change_script(&self) -> Result<bitcoin::script::ScriptBuf, ()> {
		let mut ret = self.inner.get_change_script();
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, ()> {
		let mut ret = self.inner.sign_psbt(psbt);
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
}

/// A wrapper over [`WalletSourceSync`] that implements [`CoinSelectionSourceSync`] by preferring
/// UTXOs that would avoid conflicting double spends. If not enough UTXOs are available to do so,
/// conflicting double spends may happen.
///
/// For an asynchronous version of this wrapper, see [`Wallet`].
#[derive(uniffi::Object)]
pub struct WalletSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::events::bump_transaction::sync::WalletSync<std::sync::Arc<crate::lightning::events::bump_transaction::sync::WalletSourceSyncAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>,
}
#[uniffi::export]
impl WalletSync {
	/// Constructs a new [`WalletSync`] instance.
	#[uniffi::constructor]
	pub fn new(source: std::sync::Arc<dyn crate::lightning::events::bump_transaction::sync::WalletSourceSync>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::events::bump_transaction::sync::WalletSync<std::sync::Arc<crate::lightning::events::bump_transaction::sync::WalletSourceSyncAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::new(std::sync::Arc::new(crate::lightning::events::bump_transaction::sync::WalletSourceSyncAdapter { inner: source }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }));
		Self { inner: std::sync::Arc::new(ret) }
	}
}

/// WalletSync can be used directly anywhere an implementation of CoinSelectionSourceSync is expected,
/// using its native implementation of the trait.
#[uniffi::export]
impl CoinSelectionSourceSync for WalletSync {
	fn select_confirmed_utxos(&self, claim_id: lightning::chain::ClaimId, must_spend: Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Input>>, must_pay_to: Vec<bitcoin::transaction::TxOut>, target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> Result<std::sync::Arc<crate::lightning::events::bump_transaction::CoinSelection>, crate::LdkError> {
		let mut ret = lightning::events::bump_transaction::sync::CoinSelectionSourceSync::select_confirmed_utxos(&*self.inner, claim_id, must_spend.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), &must_pay_to.into_iter().map(|inner_arg| inner_arg).collect::<Vec<_>>()[..], target_feerate_sat_per_1000_weight, max_tx_weight);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::events::bump_transaction::CoinSelection { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, crate::LdkError> {
		let mut ret = lightning::events::bump_transaction::sync::CoinSelectionSourceSync::sign_psbt(&*self.inner, psbt);
		match ret {
			Ok(res) => Ok(res),
			Err(e) => Err(crate::LdkError::Other { msg: format!("{:?}", e) }),
		}
	}
}

/// An abstraction over a bitcoin wallet that can perform coin selection over a set of UTXOs and can
/// sign for them. The coin selection method aims to mimic Bitcoin Core's `fundrawtransaction` RPC,
/// which most wallets should be able to satisfy. Otherwise, consider implementing
/// [`WalletSourceSync`], which can provide a default implementation of this trait when used with
/// [`WalletSync`].
///
/// For an asynchronous version of this trait, see [`CoinSelectionSource`].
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
	fn select_confirmed_utxos(&self, claim_id: lightning::chain::ClaimId, must_spend: Vec<std::sync::Arc<crate::lightning::events::bump_transaction::Input>>, must_pay_to: Vec<bitcoin::transaction::TxOut>, target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> Result<std::sync::Arc<crate::lightning::events::bump_transaction::CoinSelection>, crate::LdkError>;
	/// Signs and provides the full witness for all inputs within the transaction known to the
	/// trait (i.e., any provided via [`CoinSelectionSourceSync::select_confirmed_utxos`]).
	///
	/// If your wallet does not support signing PSBTs you can call `psbt.extract_tx()` to get the
	/// unsigned transaction and then sign it with your wallet.
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, crate::LdkError>;
}

/// A holder for a (possibly foreign-language) implementation of CoinSelectionSourceSync,
/// implementing the native rust-lightning trait for it.
#[derive(Clone)]
pub struct CoinSelectionSourceSyncAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn CoinSelectionSourceSync>,
}
impl lightning::events::bump_transaction::sync::CoinSelectionSourceSync for CoinSelectionSourceSyncAdapter {
	fn select_confirmed_utxos(&self, claim_id: lightning::chain::ClaimId, must_spend: Vec<lightning::events::bump_transaction::Input>, must_pay_to: &[bitcoin::transaction::TxOut], target_feerate_sat_per_1000_weight: u32, max_tx_weight: u64) -> Result<lightning::events::bump_transaction::CoinSelection, ()> {
		let mut ret = self.inner.select_confirmed_utxos(claim_id, must_spend.into_iter().map(|inner_ret| std::sync::Arc::new(crate::lightning::events::bump_transaction::Input { inner: std::sync::RwLock::new(inner_ret) })).collect(), must_pay_to.iter().map(|inner_val| Clone::clone(inner_val)).collect(), target_feerate_sat_per_1000_weight, max_tx_weight);
		match ret {
			Ok(res) => Ok({ let inner_lock = res.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			Err(_) => Err(()),
		}
	}
	fn sign_psbt(&self, psbt: bitcoin::psbt::Psbt) -> Result<bitcoin::transaction::Transaction, ()> {
		let mut ret = self.inner.sign_psbt(psbt);
		match ret {
			Ok(res) => Ok(res),
			Err(_) => Err(()),
		}
	}
}

/// A handler for [`Event::BumpTransaction`] events that sources confirmed UTXOs from a
/// [`CoinSelectionSourceSync`] to fee bump transactions via Child-Pays-For-Parent (CPFP) or
/// Replace-By-Fee (RBF).
///
/// For an asynchronous version of this handler, see [`BumpTransactionEventHandler`].
///
/// [`Event::BumpTransaction`]: crate::events::Event::BumpTransaction
#[derive(uniffi::Object)]
pub struct BumpTransactionEventHandlerSync {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::Arc<lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync<std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::events::bump_transaction::sync::CoinSelectionSourceSyncAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>,
}
#[uniffi::export]
impl BumpTransactionEventHandlerSync {
	/// Constructs a new instance of [`BumpTransactionEventHandlerSync`].
	#[uniffi::constructor]
	pub fn new(broadcaster: std::sync::Arc<dyn crate::lightning::chain::chaininterface::BroadcasterInterface>, utxo_source: std::sync::Arc<dyn crate::lightning::events::bump_transaction::sync::CoinSelectionSourceSync>, signer_provider: std::sync::Arc<dyn crate::lightning::sign::SignerProvider>, logger: std::sync::Arc<dyn crate::lightning::util::logger::Logger>) -> Self {
		let mut ret = <lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync<std::sync::Arc<crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter>, std::sync::Arc<crate::lightning::events::bump_transaction::sync::CoinSelectionSourceSyncAdapter>, std::sync::Arc<crate::lightning::sign::SignerProviderAdapter>, std::sync::Arc<crate::lightning::util::logger::LoggerAdapter>>>::new(std::sync::Arc::new(crate::lightning::chain::chaininterface::BroadcasterInterfaceAdapter { inner: broadcaster }), std::sync::Arc::new(crate::lightning::events::bump_transaction::sync::CoinSelectionSourceSyncAdapter { inner: utxo_source }), std::sync::Arc::new(crate::lightning::sign::SignerProviderAdapter { inner: signer_provider }), std::sync::Arc::new(crate::lightning::util::logger::LoggerAdapter { inner: logger }));
		Self { inner: std::sync::Arc::new(ret) }
	}
	/// Handles all variants of [`BumpTransactionEvent`].
	pub fn handle_event(&self, event: crate::lightning::events::bump_transaction::BumpTransactionEvent) {
		let mut ret = self.inner.handle_event(&(event.into_native()));
		ret
	}
}
