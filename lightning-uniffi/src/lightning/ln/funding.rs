// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Types pertaining to funding channels.

/// Error returned when building a [`FundingContribution`] from a [`FundingTemplate`].
#[derive(Clone, uniffi::Error)]
pub enum FundingContributionError {
	/// The feerate exceeds the maximum allowed feerate.
	FeeRateExceedsMaximum {
		/// The requested feerate.
		feerate: bitcoin::FeeRate,
		/// The maximum allowed feerate.
		max_feerate: bitcoin::FeeRate,
	},
	/// The feerate is below the minimum RBF feerate.
	///
	/// Note: [`FundingTemplate::min_rbf_feerate`] may be derived from an in-progress
	/// negotiation that later aborts, leaving a stale (higher than necessary) minimum. If
	/// this error occurs after receiving [`Event::SpliceNegotiationFailed`], call
	/// [`ChannelManager::splice_channel`] again to get a fresh template.
	///
	/// [`Event::SpliceNegotiationFailed`]: crate::events::Event::SpliceNegotiationFailed
	/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
	FeeRateBelowRbfMinimum {
		/// The requested feerate.
		feerate: bitcoin::FeeRate,
		/// The minimum RBF feerate.
		min_rbf_feerate: bitcoin::FeeRate,
	},
	/// The splice value is invalid (zero, empty outputs, duplicate inputs or outputs, exceeds the
	/// maximum money supply, or splices out more than the available channel balance).
	InvalidSpliceValue,
	/// An input's `prevtx` is too large to fit in a `tx_add_input` message.
	PrevTxTooLarge,
	/// Coin selection failed to find suitable inputs.
	CoinSelectionFailed,
	/// Coin selection is required but no coin selection source was provided.
	///
	/// This can also be returned when reusing a prior contribution would otherwise satisfy the
	/// request, but that prior contribution cannot be adjusted in-place to the requested feerate.
	/// For example, an input-backed prior contribution may no longer have enough fee buffer in its
	/// change output to absorb the higher fee. In that case, providing a coin selection source lets
	/// the builder fall back to fresh coin selection, which may replace the prior input set instead
	/// of preserving it.
	MissingCoinSelectionSource,
	/// The request cannot be satisfied using the manually selected inputs.
	ManuallySelectedInputsInsufficient,
	/// This template cannot build an RBF contribution.
	NotRbfScenario,
}
impl FundingContributionError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::ln::funding::FundingContributionError) -> Self {
		match native {
			lightning::ln::funding::FundingContributionError::FeeRateExceedsMaximum { feerate, max_feerate, .. } => FundingContributionError::FeeRateExceedsMaximum {
				feerate: Clone::clone(feerate),
				max_feerate: Clone::clone(max_feerate),
			},
			lightning::ln::funding::FundingContributionError::FeeRateBelowRbfMinimum { feerate, min_rbf_feerate, .. } => FundingContributionError::FeeRateBelowRbfMinimum {
				feerate: Clone::clone(feerate),
				min_rbf_feerate: Clone::clone(min_rbf_feerate),
			},
			lightning::ln::funding::FundingContributionError::InvalidSpliceValue => FundingContributionError::InvalidSpliceValue,
			lightning::ln::funding::FundingContributionError::PrevTxTooLarge => FundingContributionError::PrevTxTooLarge,
			lightning::ln::funding::FundingContributionError::CoinSelectionFailed => FundingContributionError::CoinSelectionFailed,
			lightning::ln::funding::FundingContributionError::MissingCoinSelectionSource => FundingContributionError::MissingCoinSelectionSource,
			lightning::ln::funding::FundingContributionError::ManuallySelectedInputsInsufficient => FundingContributionError::ManuallySelectedInputsInsufficient,
			lightning::ln::funding::FundingContributionError::NotRbfScenario => FundingContributionError::NotRbfScenario,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of FundingContributionError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::ln::funding::FundingContributionError {
		match self {
			FundingContributionError::FeeRateExceedsMaximum { feerate, max_feerate, } => lightning::ln::funding::FundingContributionError::FeeRateExceedsMaximum {
				feerate: feerate,
				max_feerate: max_feerate,
			},
			FundingContributionError::FeeRateBelowRbfMinimum { feerate, min_rbf_feerate, } => lightning::ln::funding::FundingContributionError::FeeRateBelowRbfMinimum {
				feerate: feerate,
				min_rbf_feerate: min_rbf_feerate,
			},
			FundingContributionError::InvalidSpliceValue => lightning::ln::funding::FundingContributionError::InvalidSpliceValue,
			FundingContributionError::PrevTxTooLarge => lightning::ln::funding::FundingContributionError::PrevTxTooLarge,
			FundingContributionError::CoinSelectionFailed => lightning::ln::funding::FundingContributionError::CoinSelectionFailed,
			FundingContributionError::MissingCoinSelectionSource => lightning::ln::funding::FundingContributionError::MissingCoinSelectionSource,
			FundingContributionError::ManuallySelectedInputsInsufficient => lightning::ln::funding::FundingContributionError::ManuallySelectedInputsInsufficient,
			FundingContributionError::NotRbfScenario => lightning::ln::funding::FundingContributionError::NotRbfScenario,
		}
	}
}
impl core::fmt::Display for FundingContributionError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl core::fmt::Debug for FundingContributionError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for FundingContributionError {}

/// Get the string representation of a FundingContributionError
#[uniffi::export]
pub fn funding_contribution_error_to_str(obj: crate::lightning::ln::funding::FundingContributionError) -> String {
	format!("{}", obj.into_native())
}

/// A template for contributing to a channel's splice funding transaction.
///
/// This is returned from [`ChannelManager::splice_channel`] when a channel is ready to be
/// spliced. A [`FundingContribution`] must be obtained from it and passed to
/// [`ChannelManager::funding_contributed`] in order to resume the splicing process.
///
/// # Building a Contribution
///
/// For a fresh splice (including one queued behind a confirmed candidate), either use the
/// convenience methods [`FundingTemplate::splice_in_sync`] and [`FundingTemplate::splice_out`] or
/// start with [`FundingTemplate::without_prior_contribution`] to compose a request manually.
///
/// The builder API supports adding value, adding withdrawal outputs, or both. Attach a wallet
/// when the request may need new wallet inputs; pure splice-out requests can be built without one
/// and pay fees from the channel balance.
///
/// # Replace By Fee (RBF)
///
/// When an unconfirmed pending splice exists that hasn't been locked yet, use
/// [`FundingTemplate::rbf_prior_contribution_sync`] (or
/// [`FundingTemplate::rbf_prior_contribution`] for async) to retry the stored prior contribution
/// at an RBF-compatible feerate. To amend that prior request before building, start from
/// [`FundingTemplate::with_prior_contribution`] instead.
///
/// Check [`FundingTemplate::min_rbf_feerate`] for the minimum feerate required (the greater of
/// the previous feerate + 25 sat/kwu and the spec's 25/24 rule). Use
/// [`FundingTemplate::prior_contribution`] to inspect the stored contribution before deciding
/// whether to reuse it or replace it with a fresh request via
/// [`FundingTemplate::without_prior_contribution`].
///
/// A template with a prior contribution is tied to the pending splice attempt that contribution
/// belongs to. Once that attempt is no longer pending, contributions built from the template --
/// even ones that kept none of its inputs and outputs -- are rejected as stale by
/// [`ChannelManager::funding_contributed`]; obtain a fresh template instead.
///
/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
/// [`ChannelManager::funding_contributed`]: crate::ln::channelmanager::ChannelManager::funding_contributed
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct FundingTemplate {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::funding::FundingTemplate>,
}
impl core::fmt::Debug for FundingTemplate {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FundingTemplate {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl FundingTemplate {
	/// Creates a copy of this FundingTemplate: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Returns the minimum RBF feerate, if this template is for an RBF attempt.
	///
	/// When set, the `min_feerate` passed to the splice/builder methods must be at least this
	/// value.
	pub fn min_rbf_feerate(&self) -> Option<bitcoin::FeeRate> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.min_rbf_feerate();
		ret.map(|inner_ret| inner_ret)
	}
	/// Returns a reference to the prior contribution from a previous splice negotiation, if
	/// available.
	///
	/// Use this to inspect the prior contribution's current parameters (for example,
	/// [`FundingContribution::outputs`], [`FundingContribution::change_output`], and
	/// [`FundingContribution::net_value`]) before deciding
	/// whether to reuse it via [`FundingTemplate::rbf_prior_contribution`] or build a fresh
	/// contribution with different parameters using
	/// [`FundingTemplate::without_prior_contribution`].
	///
	/// Note: the returned contribution may reflect a different feerate than originally provided,
	/// as it may have been adjusted for RBF or for the counterparty's feerate when acting as
	/// the acceptor. This can change other parameters too; for example, the amount added to the
	/// channel may increase if the change output was removed to cover a higher fee.
	///
	/// The returned value is a copy: changing it does not change this FundingTemplate.
	pub fn prior_contribution(&self) -> Option<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.prior_contribution();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// Creates a [`FundingBuilder`] for constructing a contribution.
	///
	/// If a prior contribution is available, the builder starts from it automatically and builder
	/// mutations amend that prior request. Use [`FundingTemplate::without_prior_contribution`] to
	/// start empty instead.
	///
	/// `feerate` is the feerate used for fee estimation and, if wallet inputs are needed, coin
	/// selection. When [`FundingTemplate::min_rbf_feerate`] is set, it must be at least that value.
	/// `max_feerate` is the highest feerate we are willing to tolerate if we end up as the
	/// acceptor, and must be at least `feerate`.
	pub fn with_prior_contribution(&self, feerate: bitcoin::FeeRate, max_feerate: bitcoin::FeeRate) -> std::sync::Arc<crate::lightning::ln::funding::FundingBuilder> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.with_prior_contribution(feerate, max_feerate);
		std::sync::Arc::new(crate::lightning::ln::funding::FundingBuilder { inner: std::sync::RwLock::new(ret) })
	}
	/// Creates a [`FundingBuilder`] for constructing a contribution without using any prior
	/// contribution.
	///
	/// `feerate` and `max_feerate` have the same meaning as in
	/// [`FundingTemplate::with_prior_contribution`]. This is useful when an RBF template carries a
	/// prior contribution but the caller wants to replace, rather than amend, that request.
	pub fn without_prior_contribution(&self, feerate: bitcoin::FeeRate, max_feerate: bitcoin::FeeRate) -> std::sync::Arc<crate::lightning::ln::funding::FundingBuilder> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.without_prior_contribution(feerate, max_feerate);
		std::sync::Arc::new(crate::lightning::ln::funding::FundingBuilder { inner: std::sync::RwLock::new(ret) })
	}
	/// Creates a [`FundingContribution`] for adding funds to a channel.
	///
	/// This is the synchronous variant of [`FundingTemplate::splice_in`]; `value_added`,
	/// `min_feerate`, `max_feerate`, and `wallet` have the same meaning, including the restriction
	/// on prior contributions with manually selected inputs.
	pub fn splice_in_sync(&self, value_added: crate::custom_types::SatAmount, min_feerate: bitcoin::FeeRate, max_feerate: bitcoin::FeeRate, wallet: std::sync::Arc<crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync>) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>, crate::lightning::ln::funding::FundingContributionError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.splice_in_sync(value_added, min_feerate, max_feerate, Clone::clone(&*wallet));
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
		}
	}
	/// Creates a [`FundingContribution`] for adding funds to a channel using manually selected
	/// inputs.
	///
	/// This is a convenience wrapper around [`FundingTemplate::with_prior_contribution`] with no
	/// wallet attached. Each input is fully consumed with no change output, so the amount added to
	/// the channel is derived from the total input value minus the estimated fee.
	///
	/// When a prior contribution with manually selected inputs is present, `inputs` are appended to
	/// the prior [`FundingContribution::inputs`] instead of replacing them. Use
	/// [`FundingTemplate::without_prior_contribution`] if you want to replace the prior request
	/// instead. If the template carries a coin-selected prior contribution, manual inputs are
	/// incompatible and this method returns [`FundingContributionError::InvalidSpliceValue`].
	///
	/// `inputs` are the additional manually selected inputs to fully consume. `min_feerate` is the
	/// feerate used for fee estimation and must be at least [`FundingTemplate::min_rbf_feerate`]
	/// when that is set. `max_feerate` is the highest feerate we are willing to tolerate if we end
	/// up as the acceptor, and must be at least `min_feerate`.
	pub fn splice_in_inputs(&self, inputs: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>>, min_feerate: bitcoin::FeeRate, max_feerate: bitcoin::FeeRate) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>, crate::lightning::ln::funding::FundingContributionError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.splice_in_inputs(inputs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect(), min_feerate, max_feerate);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
		}
	}
	/// Creates a [`FundingContribution`] for removing funds from a channel.
	///
	/// This is a convenience wrapper around [`FundingTemplate::with_prior_contribution`] with no
	/// wallet attached. For a fresh splice, fees are paid from the channel balance, so this does
	/// not perform coin selection or spend wallet inputs. When a prior contribution is present,
	/// `outputs` are appended to the prior [`FundingContribution::outputs`] instead of replacing
	/// them. Use [`FundingTemplate::without_prior_contribution`] if you want to replace the prior
	/// outputs instead.
	///
	/// `outputs` are the additional withdrawal outputs to include. `min_feerate` is the feerate
	/// used for fee estimation and must be at least [`FundingTemplate::min_rbf_feerate`] when that
	/// is set. `max_feerate` is the highest feerate we are willing to tolerate if we end up as the
	/// acceptor, and must be at least `min_feerate`.
	///
	/// If amending a prior contribution would require selecting new wallet inputs, this method
	/// returns [`FundingContributionError::MissingCoinSelectionSource`]. This can happen, for
	/// example, when the prior contribution was input-backed and its existing change output cannot
	/// absorb the additional withdrawal outputs or the higher fee implied by `min_feerate`. In
	/// that case, use the builder APIs with a coin selection source instead.
	pub fn splice_out(&self, outputs: Vec<bitcoin::transaction::TxOut>, min_feerate: bitcoin::FeeRate, max_feerate: bitcoin::FeeRate) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>, crate::lightning::ln::funding::FundingContributionError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.splice_out(outputs.into_iter().map(|inner_arg| inner_arg).collect(), min_feerate, max_feerate);
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
		}
	}
	/// Creates a [`FundingContribution`] for an RBF (Replace-By-Fee) attempt on a pending splice.
	///
	/// This is the synchronous variant of [`FundingTemplate::rbf_prior_contribution`]; `feerate`,
	/// `max_feerate`, and `wallet` have the same meaning.
	pub fn rbf_prior_contribution_sync(&self, feerate: Option<bitcoin::FeeRate>, max_feerate: bitcoin::FeeRate, wallet: std::sync::Arc<crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync>) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>, crate::lightning::ln::funding::FundingContributionError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.rbf_prior_contribution_sync(feerate.map(|inner_arg| inner_arg), max_feerate, Clone::clone(&*wallet));
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
		}
	}
}

/// The components of a funding transaction contributed by one party.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq, Hash)]
pub struct FundingContribution {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::funding::FundingContribution>,
}
impl core::fmt::Debug for FundingContribution {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FundingContribution {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
impl core::hash::Hash for FundingContribution {
	fn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {
		core::hash::Hash::hash(&*self.inner.read().unwrap(), hasher)
	}
}
#[uniffi::export]
impl FundingContribution {
	/// Serialize the FundingContribution object into a byte array which can be read by FundingContribution::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a FundingContribution from a byte array, created by FundingContribution::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::ln::funding::FundingContribution as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// Creates a copy of this FundingContribution: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// The positive value added to the channel after explicit outputs and fees.
	///
	/// This saturates at zero for net-negative contributions. See [`Self::net_value`] for the full
	/// signed contribution to the channel.
	pub fn value_added(&self) -> crate::custom_types::SatAmount {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.value_added();
		ret
	}
	/// Returns the estimated on-chain fee this contribution is responsible for paying.
	pub fn estimated_fee(&self) -> crate::custom_types::SatAmount {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.estimated_fee();
		ret
	}
	/// Returns the inputs included in this contribution.
	///
	/// The returned value is a copy: changing it does not change this FundingContribution.
	pub fn inputs(&self) -> Vec<std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.inputs();
		ret.iter().map(|inner_val| std::sync::Arc::new(crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Returns the outputs (e.g., withdrawal destinations) included in this contribution.
	///
	/// This does not include the change output; see [`FundingContribution::change_output`].
	pub fn outputs(&self) -> Vec<bitcoin::transaction::TxOut> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.outputs();
		ret.iter().map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// Returns the change output included in this contribution, if any.
	///
	/// When coin selection provides more value than needed for the funding contribution and fees,
	/// the surplus is returned to the wallet via this change output.
	pub fn change_output(&self) -> Option<bitcoin::transaction::TxOut> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.change_output();
		ret.map(|inner_val| Clone::clone(inner_val))
	}
	/// Returns the inputs this contribution reserved for itself: those included in it other than
	/// any inherited from a splice attempt that remains pending. These are what a failure of this
	/// contribution releases through [`Event::DiscardFunding`], and so what must be reserved again
	/// before retrying with it.
	///
	/// [`Event::DiscardFunding`]: crate::events::Event::DiscardFunding
	///
	/// The returned value is a copy: changing it does not change this FundingContribution.
	pub fn reserved_inputs(&self) -> Vec<std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.reserved_inputs();
		ret.map(|inner_val| std::sync::Arc::new(crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })).collect()
	}
	/// Returns the outputs this contribution reserved for itself, including any change output:
	/// those included in it other than any inherited from a splice attempt that remains pending.
	/// These are what a failure of this contribution releases through [`Event::DiscardFunding`],
	/// and so what must be reserved again before retrying with it.
	///
	/// [`Event::DiscardFunding`]: crate::events::Event::DiscardFunding
	pub fn reserved_outputs(&self) -> Vec<bitcoin::transaction::TxOut> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.reserved_outputs();
		ret.map(|inner_val| Clone::clone(inner_val)).collect()
	}
	/// Returns the fee rate used to select `inputs` (the minimum feerate).
	pub fn feerate(&self) -> bitcoin::FeeRate {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.feerate();
		ret
	}
	/// Returns the maximum fee rate this contribution will accept as acceptor before rejecting
	/// the splice.
	pub fn max_feerate(&self) -> bitcoin::FeeRate {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.max_feerate();
		ret
	}
	/// The net value contributed to a channel by the splice.
	pub fn net_value(&self) -> bitcoin::amount::SignedAmount {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.net_value();
		ret
	}
}

/// A builder for composing or amending a [`FundingContribution`].
///
/// The builder tracks either a requested amount to add to the channel or a fixed set of manually
/// selected inputs, together with any explicit withdrawal outputs. Building without an attached
/// wallet only succeeds when the request can be satisfied by reusing or amending a prior
/// contribution, by using only manually selected inputs, or by constructing a splice-out that
/// pays fees from the channel balance.
///
/// Attach a wallet via [`FundingBuilder::with_coin_selection_source`] or
/// [`FundingBuilder::with_coin_selection_source_sync`] when the request may need new wallet
/// inputs. Manually selected inputs are not supplemented with coin selection.
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct FundingBuilder {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::funding::FundingBuilder>,
}
impl core::fmt::Debug for FundingBuilder {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::cmp::PartialEq for FundingBuilder {
	fn eq(&self, other: &Self) -> bool {
		if std::ptr::eq(self, other) { return true; }
		core::cmp::PartialEq::eq(&*self.inner.read().unwrap(), &*other.inner.read().unwrap())
	}
}
#[uniffi::export]
impl FundingBuilder {
	/// Creates a copy of this FundingBuilder: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Attaches a synchronous [`CoinSelectionSourceSync`] for later use.
	///
	/// The wallet is only consulted if [`SyncFundingBuilder::build`] cannot satisfy the request by
	/// reusing a prior contribution, by using only manually selected inputs, or by constructing a
	/// pure splice-out directly.
	///
	/// The returned SyncFundingBuilder keeps the implementation passed as `wallet` alive for as long as
	/// it holds it.
	pub fn with_coin_selection_source_sync(&self, wallet: std::sync::Arc<crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync>) -> std::sync::Arc<crate::lightning::ln::funding::SyncFundingBuilder> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.with_coin_selection_source_sync(Clone::clone(&*wallet));
		std::sync::Arc::new(crate::lightning::ln::funding::SyncFundingBuilder { inner: std::sync::RwLock::new(ret) })
	}
	/// Adds a manually selected input to the request.
	///
	/// Each input is fully consumed with no change output. When built without additional coin
	/// selection, the inputs and explicit outputs are modeled by their net effect on the channel:
	/// the contribution may be net-positive or net-negative before fees.
	///
	/// Manually selected inputs are a separate request mode and cannot be combined with requesting
	/// additional coin-selected value. If the manually selected inputs cannot satisfy the request,
	/// [`FundingBuilder::build`] returns
	/// [`FundingContributionError::ManuallySelectedInputsInsufficient`] instead of falling back to
	/// coin selection.
	///
	/// Returns [`FundingContributionError::InvalidSpliceValue`] if the builder already has a
	/// coin-selected value request.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn add_input(self: std::sync::Arc<Self>, input: std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingBuilder>, crate::lightning::ln::funding::FundingContributionError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.add_input({ let inner_lock = input.inner.read().unwrap(); Clone::clone(&*inner_lock) });
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(e) => return Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Adds manually selected inputs to the request.
	///
	/// Each input is fully consumed with no change output. When built without additional coin
	/// selection, the inputs and explicit outputs are modeled by their net effect on the channel:
	/// the contribution may be net-positive or net-negative before fees.
	///
	/// Manually selected inputs are a separate request mode and cannot be combined with requesting
	/// additional coin-selected value. If the manually selected inputs cannot satisfy the request,
	/// [`FundingBuilder::build`] returns
	/// [`FundingContributionError::ManuallySelectedInputsInsufficient`] instead of falling back to
	/// coin selection.
	///
	/// Returns [`FundingContributionError::InvalidSpliceValue`] if the builder already has a
	/// coin-selected value request.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn add_inputs(self: std::sync::Arc<Self>, inputs: Vec<std::sync::Arc<crate::lightning::util::wallet_utils::ConfirmedUtxo>>) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingBuilder>, crate::lightning::ln::funding::FundingContributionError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.add_inputs(inputs.into_iter().map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }).collect());
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(e) => return Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Removes all manually selected inputs whose outpoint matches `outpoint`.
	///
	/// Returns [`FundingContributionError::InvalidSpliceValue`] if the builder already has a
	/// coin-selected value request.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn remove_input(self: std::sync::Arc<Self>, outpoint: bitcoin::transaction::OutPoint) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingBuilder>, crate::lightning::ln::funding::FundingContributionError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.remove_input(&outpoint);
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(e) => return Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Adds a withdrawal output to the request.
	///
	/// `output` is appended to the current set of explicit outputs. If the builder was seeded from
	/// a prior contribution, this adds an additional withdrawal on top of the prior outputs. This
	/// does not affect any change output derived when the contribution is built.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn add_output(self: std::sync::Arc<Self>, output: bitcoin::transaction::TxOut) -> std::sync::Arc<crate::lightning::ln::funding::FundingBuilder> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.add_output(output);
			*this_guard = ret;
		}
		self
	}
	/// Adds withdrawal outputs to the request.
	///
	/// `outputs` are appended to the current set of explicit outputs. If the builder was seeded
	/// from a prior contribution, this adds additional withdrawals on top of the prior outputs.
	/// This does not affect any change output derived when the contribution is built.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn add_outputs(self: std::sync::Arc<Self>, outputs: Vec<bitcoin::transaction::TxOut>) -> std::sync::Arc<crate::lightning::ln::funding::FundingBuilder> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.add_outputs(outputs.into_iter().map(|inner_arg| inner_arg).collect());
			*this_guard = ret;
		}
		self
	}
	/// Removes all explicit withdrawal outputs whose script pubkey matches `script_pubkey`.
	///
	/// This only affects outputs returned by [`FundingContribution::outputs`]; it never removes the
	/// change output returned by [`FundingContribution::change_output`].
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn remove_outputs(self: std::sync::Arc<Self>, script_pubkey: bitcoin::script::ScriptBuf) -> std::sync::Arc<crate::lightning::ln::funding::FundingBuilder> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.remove_outputs(&script_pubkey);
			*this_guard = ret;
		}
		self
	}
	/// Builds a [`FundingContribution`] without coin selection.
	///
	/// This succeeds when the request can be satisfied by reusing or amending a prior
	/// contribution, by using only manually selected inputs, or by building a splice-out
	/// contribution that pays fees from the channel balance.
	///
	/// Returns [`FundingContributionError::MissingCoinSelectionSource`] if additional wallet
	/// inputs are needed, or [`FundingContributionError::ManuallySelectedInputsInsufficient`] if
	/// the manually selected inputs cannot satisfy the request.
	pub fn build(&self) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>, crate::lightning::ln::funding::FundingContributionError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.build();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
		}
	}
}

/// A [`FundingBuilder`] with an attached synchronous [`CoinSelectionSourceSync`].
///
/// Created by [`FundingBuilder::with_coin_selection_source_sync`]. The attached wallet is only
/// used if the request cannot be satisfied by reusing a prior contribution, by using only
/// manually selected inputs, or by building a pure splice-out directly.
///
/// A SyncFundingBuilder keeps the trait implementations it is given alive for as long as it holds
/// them. An implementation given to a SyncFundingBuilder must not, in turn, keep that
/// SyncFundingBuilder alive - directly or through other objects: neither would ever be freed. An
/// implementation which needs the SyncFundingBuilder holds a weak reference (of its language) to
/// the very object the application keeps, or releases its reference at shutdown. See "Object
/// lifetimes and reference cycles" in the documentation of these bindings.
#[derive(uniffi::Object)]
pub struct SyncFundingBuilder {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::ln::funding::SyncFundingBuilder<crate::lightning::util::wallet_utils::AnyCoinSelectionSourceSync>>,
}
#[uniffi::export]
impl SyncFundingBuilder {
	/// Creates a copy of this SyncFundingBuilder: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Adds a withdrawal output to the request.
	///
	/// `output` is appended to the current set of explicit outputs. If the builder was seeded from
	/// a prior contribution, this adds an additional withdrawal on top of the prior outputs. This
	/// does not affect any change output derived when the contribution is built.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn add_output(self: std::sync::Arc<Self>, output: bitcoin::transaction::TxOut) -> std::sync::Arc<crate::lightning::ln::funding::SyncFundingBuilder> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.add_output(output);
			*this_guard = ret;
		}
		self
	}
	/// Adds withdrawal outputs to the request.
	///
	/// `outputs` are appended to the current set of explicit outputs. If the builder was seeded
	/// from a prior contribution, this adds additional withdrawals on top of the prior outputs.
	/// This does not affect any change output derived when the contribution is built.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn add_outputs(self: std::sync::Arc<Self>, outputs: Vec<bitcoin::transaction::TxOut>) -> std::sync::Arc<crate::lightning::ln::funding::SyncFundingBuilder> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.add_outputs(outputs.into_iter().map(|inner_arg| inner_arg).collect());
			*this_guard = ret;
		}
		self
	}
	/// Removes all explicit withdrawal outputs whose script pubkey matches `script_pubkey`.
	///
	/// This only affects outputs returned by [`FundingContribution::outputs`]; it never removes the
	/// change output returned by [`FundingContribution::change_output`].
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone.)
	pub fn remove_outputs(self: std::sync::Arc<Self>, script_pubkey: bitcoin::script::ScriptBuf) -> std::sync::Arc<crate::lightning::ln::funding::SyncFundingBuilder> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.remove_outputs(&script_pubkey);
			*this_guard = ret;
		}
		self
	}
	/// Increases the requested amount to add to the channel.
	///
	/// `value` is added on top of the builder's current request. If the builder was seeded from a
	/// prior contribution, this increases that prior contribution's current amount added to the
	/// channel. If the updated request cannot be satisfied in-place, [`SyncFundingBuilder::build`]
	/// may re-run coin selection and return a contribution with a different input set.
	///
	/// Returns [`FundingContributionError::InvalidSpliceValue`] if the builder already has manually
	/// selected inputs.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn add_value(self: std::sync::Arc<Self>, value: crate::custom_types::SatAmount) -> Result<std::sync::Arc<crate::lightning::ln::funding::SyncFundingBuilder>, crate::lightning::ln::funding::FundingContributionError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.add_value(value);
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(e) => return Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Decreases the requested amount to add to the channel.
	///
	/// `value` is subtracted from the builder's current request, saturating at zero. If the builder
	/// was seeded from a prior contribution, this decreases that prior contribution's current
	/// amount added to the channel. If the updated request cannot be satisfied in-place,
	/// [`SyncFundingBuilder::build`] may re-run coin selection and return a contribution with a
	/// different input set.
	///
	/// Returns [`FundingContributionError::InvalidSpliceValue`] if the builder already has manually
	/// selected inputs.
	///
	/// (Updates this object in place and returns it: calls may be chained, or made for their
	/// effect alone. If the call fails this object is left unchanged.)
	pub fn remove_value(self: std::sync::Arc<Self>, value: crate::custom_types::SatAmount) -> Result<std::sync::Arc<crate::lightning::ln::funding::SyncFundingBuilder>, crate::lightning::ln::funding::FundingContributionError> {
		{
			let mut this_guard = self.inner.write().unwrap();
			let mut this = Clone::clone(&*this_guard);
			let mut ret = this.remove_value(value);
			match ret {
				Ok(res) => { *this_guard = res; },
				Err(e) => return Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
			}
		}
		Ok(self)
	}
	/// Builds a [`FundingContribution`], using the attached synchronous wallet only when needed.
	///
	/// If the request can be satisfied by reusing or amending a prior contribution, or by building
	/// a pure splice-out directly, or by using only manually selected inputs, the attached wallet is
	/// ignored.
	pub fn build(&self) -> Result<std::sync::Arc<crate::lightning::ln::funding::FundingContribution>, crate::lightning::ln::funding::FundingContributionError> {
		let mut this = Clone::clone(&*self.inner.read().unwrap());
		let mut ret = this.build();
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning::ln::funding::FundingContribution { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning::ln::funding::FundingContributionError::from_native(&e)),
		}
	}
}
