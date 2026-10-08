// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Types pertaining to funding channels.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// Error returned when building a [`FundingContribution`] from a [`FundingTemplate`].
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum FundingContributionError {
	/// The feerate exceeds the maximum allowed feerate.
	FeeRateExceedsMaximum {
		/// The requested feerate.
		feerate: u64,
		/// The maximum allowed feerate.
		max_feerate: u64,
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
		feerate: u64,
		/// The minimum RBF feerate.
		min_rbf_feerate: u64,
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
use lightning::ln::funding::FundingContributionError as FundingContributionErrorImport;
pub(crate) type nativeFundingContributionError = FundingContributionErrorImport;

impl FundingContributionError {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeFundingContributionError {
		match self {
			FundingContributionError::FeeRateExceedsMaximum {ref feerate, ref max_feerate, } => {
				let mut feerate_nonref = Clone::clone(feerate);
				let mut max_feerate_nonref = Clone::clone(max_feerate);
				nativeFundingContributionError::FeeRateExceedsMaximum {
					feerate: ::bitcoin::FeeRate::from_sat_per_kwu(feerate_nonref),
					max_feerate: ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate_nonref),
				}
			},
			FundingContributionError::FeeRateBelowRbfMinimum {ref feerate, ref min_rbf_feerate, } => {
				let mut feerate_nonref = Clone::clone(feerate);
				let mut min_rbf_feerate_nonref = Clone::clone(min_rbf_feerate);
				nativeFundingContributionError::FeeRateBelowRbfMinimum {
					feerate: ::bitcoin::FeeRate::from_sat_per_kwu(feerate_nonref),
					min_rbf_feerate: ::bitcoin::FeeRate::from_sat_per_kwu(min_rbf_feerate_nonref),
				}
			},
			FundingContributionError::InvalidSpliceValue => nativeFundingContributionError::InvalidSpliceValue,
			FundingContributionError::PrevTxTooLarge => nativeFundingContributionError::PrevTxTooLarge,
			FundingContributionError::CoinSelectionFailed => nativeFundingContributionError::CoinSelectionFailed,
			FundingContributionError::MissingCoinSelectionSource => nativeFundingContributionError::MissingCoinSelectionSource,
			FundingContributionError::ManuallySelectedInputsInsufficient => nativeFundingContributionError::ManuallySelectedInputsInsufficient,
			FundingContributionError::NotRbfScenario => nativeFundingContributionError::NotRbfScenario,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeFundingContributionError {
		match self {
			FundingContributionError::FeeRateExceedsMaximum {mut feerate, mut max_feerate, } => {
				nativeFundingContributionError::FeeRateExceedsMaximum {
					feerate: ::bitcoin::FeeRate::from_sat_per_kwu(feerate),
					max_feerate: ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate),
				}
			},
			FundingContributionError::FeeRateBelowRbfMinimum {mut feerate, mut min_rbf_feerate, } => {
				nativeFundingContributionError::FeeRateBelowRbfMinimum {
					feerate: ::bitcoin::FeeRate::from_sat_per_kwu(feerate),
					min_rbf_feerate: ::bitcoin::FeeRate::from_sat_per_kwu(min_rbf_feerate),
				}
			},
			FundingContributionError::InvalidSpliceValue => nativeFundingContributionError::InvalidSpliceValue,
			FundingContributionError::PrevTxTooLarge => nativeFundingContributionError::PrevTxTooLarge,
			FundingContributionError::CoinSelectionFailed => nativeFundingContributionError::CoinSelectionFailed,
			FundingContributionError::MissingCoinSelectionSource => nativeFundingContributionError::MissingCoinSelectionSource,
			FundingContributionError::ManuallySelectedInputsInsufficient => nativeFundingContributionError::ManuallySelectedInputsInsufficient,
			FundingContributionError::NotRbfScenario => nativeFundingContributionError::NotRbfScenario,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &FundingContributionErrorImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeFundingContributionError) };
		match native {
			nativeFundingContributionError::FeeRateExceedsMaximum {ref feerate, ref max_feerate, } => {
				let mut feerate_nonref = Clone::clone(feerate);
				let mut max_feerate_nonref = Clone::clone(max_feerate);
				FundingContributionError::FeeRateExceedsMaximum {
					feerate: feerate_nonref.to_sat_per_kwu(),
					max_feerate: max_feerate_nonref.to_sat_per_kwu(),
				}
			},
			nativeFundingContributionError::FeeRateBelowRbfMinimum {ref feerate, ref min_rbf_feerate, } => {
				let mut feerate_nonref = Clone::clone(feerate);
				let mut min_rbf_feerate_nonref = Clone::clone(min_rbf_feerate);
				FundingContributionError::FeeRateBelowRbfMinimum {
					feerate: feerate_nonref.to_sat_per_kwu(),
					min_rbf_feerate: min_rbf_feerate_nonref.to_sat_per_kwu(),
				}
			},
			nativeFundingContributionError::InvalidSpliceValue => FundingContributionError::InvalidSpliceValue,
			nativeFundingContributionError::PrevTxTooLarge => FundingContributionError::PrevTxTooLarge,
			nativeFundingContributionError::CoinSelectionFailed => FundingContributionError::CoinSelectionFailed,
			nativeFundingContributionError::MissingCoinSelectionSource => FundingContributionError::MissingCoinSelectionSource,
			nativeFundingContributionError::ManuallySelectedInputsInsufficient => FundingContributionError::ManuallySelectedInputsInsufficient,
			nativeFundingContributionError::NotRbfScenario => FundingContributionError::NotRbfScenario,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeFundingContributionError) -> Self {
		match native {
			nativeFundingContributionError::FeeRateExceedsMaximum {mut feerate, mut max_feerate, } => {
				FundingContributionError::FeeRateExceedsMaximum {
					feerate: feerate.to_sat_per_kwu(),
					max_feerate: max_feerate.to_sat_per_kwu(),
				}
			},
			nativeFundingContributionError::FeeRateBelowRbfMinimum {mut feerate, mut min_rbf_feerate, } => {
				FundingContributionError::FeeRateBelowRbfMinimum {
					feerate: feerate.to_sat_per_kwu(),
					min_rbf_feerate: min_rbf_feerate.to_sat_per_kwu(),
				}
			},
			nativeFundingContributionError::InvalidSpliceValue => FundingContributionError::InvalidSpliceValue,
			nativeFundingContributionError::PrevTxTooLarge => FundingContributionError::PrevTxTooLarge,
			nativeFundingContributionError::CoinSelectionFailed => FundingContributionError::CoinSelectionFailed,
			nativeFundingContributionError::MissingCoinSelectionSource => FundingContributionError::MissingCoinSelectionSource,
			nativeFundingContributionError::ManuallySelectedInputsInsufficient => FundingContributionError::ManuallySelectedInputsInsufficient,
			nativeFundingContributionError::NotRbfScenario => FundingContributionError::NotRbfScenario,
		}
	}
}
/// Frees any resources used by the FundingContributionError
#[no_mangle]
pub extern "C" fn FundingContributionError_free(this_ptr: FundingContributionError) { }
/// Creates a copy of the FundingContributionError
#[no_mangle]
pub extern "C" fn FundingContributionError_clone(orig: &FundingContributionError) -> FundingContributionError {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingContributionError_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const FundingContributionError)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingContributionError_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut FundingContributionError) };
}
#[no_mangle]
/// Utility method to constructs a new FeeRateExceedsMaximum-variant FundingContributionError
pub extern "C" fn FundingContributionError_fee_rate_exceeds_maximum(feerate: u64, max_feerate: u64) -> FundingContributionError {
	FundingContributionError::FeeRateExceedsMaximum {
		feerate,
		max_feerate,
	}
}
#[no_mangle]
/// Utility method to constructs a new FeeRateBelowRbfMinimum-variant FundingContributionError
pub extern "C" fn FundingContributionError_fee_rate_below_rbf_minimum(feerate: u64, min_rbf_feerate: u64) -> FundingContributionError {
	FundingContributionError::FeeRateBelowRbfMinimum {
		feerate,
		min_rbf_feerate,
	}
}
#[no_mangle]
/// Utility method to constructs a new InvalidSpliceValue-variant FundingContributionError
pub extern "C" fn FundingContributionError_invalid_splice_value() -> FundingContributionError {
	FundingContributionError::InvalidSpliceValue}
#[no_mangle]
/// Utility method to constructs a new PrevTxTooLarge-variant FundingContributionError
pub extern "C" fn FundingContributionError_prev_tx_too_large() -> FundingContributionError {
	FundingContributionError::PrevTxTooLarge}
#[no_mangle]
/// Utility method to constructs a new CoinSelectionFailed-variant FundingContributionError
pub extern "C" fn FundingContributionError_coin_selection_failed() -> FundingContributionError {
	FundingContributionError::CoinSelectionFailed}
#[no_mangle]
/// Utility method to constructs a new MissingCoinSelectionSource-variant FundingContributionError
pub extern "C" fn FundingContributionError_missing_coin_selection_source() -> FundingContributionError {
	FundingContributionError::MissingCoinSelectionSource}
#[no_mangle]
/// Utility method to constructs a new ManuallySelectedInputsInsufficient-variant FundingContributionError
pub extern "C" fn FundingContributionError_manually_selected_inputs_insufficient() -> FundingContributionError {
	FundingContributionError::ManuallySelectedInputsInsufficient}
#[no_mangle]
/// Utility method to constructs a new NotRbfScenario-variant FundingContributionError
pub extern "C" fn FundingContributionError_not_rbf_scenario() -> FundingContributionError {
	FundingContributionError::NotRbfScenario}
/// Get a string which allows debug introspection of a FundingContributionError object
pub extern "C" fn FundingContributionError_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::ln::funding::FundingContributionError }).into()}
#[no_mangle]
/// Get the string representation of a FundingContributionError object
pub extern "C" fn FundingContributionError_to_str(o: &crate::lightning::ln::funding::FundingContributionError) -> Str {
	alloc::format!("{}", &o.to_native()).into()
}

use lightning::ln::funding::FundingTemplate as nativeFundingTemplateImport;
pub(crate) type nativeFundingTemplate = nativeFundingTemplateImport;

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
#[must_use]
#[repr(C)]
pub struct FundingTemplate {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeFundingTemplate,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for FundingTemplate {
	type Target = nativeFundingTemplate;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for FundingTemplate { }
unsafe impl core::marker::Sync for FundingTemplate { }
impl Drop for FundingTemplate {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeFundingTemplate>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the FundingTemplate, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn FundingTemplate_free(this_obj: FundingTemplate) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingTemplate_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeFundingTemplate) };
}
#[allow(unused)]
impl FundingTemplate {
	pub(crate) fn get_native_ref(&self) -> &'static nativeFundingTemplate {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeFundingTemplate {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeFundingTemplate {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a FundingTemplate object
pub extern "C" fn FundingTemplate_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::ln::funding::FundingTemplate }).into()}
impl Clone for FundingTemplate {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeFundingTemplate>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingTemplate_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeFundingTemplate) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the FundingTemplate
pub extern "C" fn FundingTemplate_clone(orig: &FundingTemplate) -> FundingTemplate {
	Clone::clone(orig)
}
/// Checks if two FundingTemplates contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn FundingTemplate_eq(a: &FundingTemplate, b: &FundingTemplate) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// Returns the minimum RBF feerate, if this template is for an RBF attempt.
///
/// When set, the `min_feerate` passed to the splice/builder methods must be at least this
/// value.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_min_rbf_feerate(this_arg: &crate::lightning::ln::funding::FundingTemplate) -> crate::c_types::derived::COption_u64Z {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.min_rbf_feerate();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_u64Z::None } else { crate::c_types::derived::COption_u64Z::Some( { ret.unwrap().to_sat_per_kwu() }) };
	local_ret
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
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_prior_contribution(this_arg: &crate::lightning::ln::funding::FundingTemplate) -> crate::lightning::ln::funding::FundingContribution {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.prior_contribution();
	let mut local_ret = crate::lightning::ln::funding::FundingContribution { inner: unsafe { (if ret.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (ret.unwrap()) }) } as *const lightning::ln::funding::FundingContribution<>) as *mut _ }, is_owned: false };
	local_ret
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
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_with_prior_contribution(this_arg: &crate::lightning::ln::funding::FundingTemplate, mut feerate: u64, mut max_feerate: u64) -> crate::lightning::ln::funding::FundingBuilder {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().with_prior_contribution(::bitcoin::FeeRate::from_sat_per_kwu(feerate), ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate));
	crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Creates a [`FundingBuilder`] for constructing a contribution without using any prior
/// contribution.
///
/// `feerate` and `max_feerate` have the same meaning as in
/// [`FundingTemplate::with_prior_contribution`]. This is useful when an RBF template carries a
/// prior contribution but the caller wants to replace, rather than amend, that request.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_without_prior_contribution(this_arg: &crate::lightning::ln::funding::FundingTemplate, mut feerate: u64, mut max_feerate: u64) -> crate::lightning::ln::funding::FundingBuilder {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().without_prior_contribution(::bitcoin::FeeRate::from_sat_per_kwu(feerate), ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate));
	crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Creates a [`FundingContribution`] for adding funds to a channel.
///
/// This is the synchronous variant of [`FundingTemplate::splice_in`]; `value_added`,
/// `min_feerate`, `max_feerate`, and `wallet` have the same meaning, including the restriction
/// on prior contributions with manually selected inputs.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_splice_in_sync(this_arg: &crate::lightning::ln::funding::FundingTemplate, mut value_added: u64, mut min_feerate: u64, mut max_feerate: u64, mut wallet: crate::lightning::util::wallet_utils::CoinSelectionSourceSync) -> crate::c_types::derived::CResult_FundingContributionFundingContributionErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().splice_in_sync(::bitcoin::amount::Amount::from_sat(value_added), ::bitcoin::FeeRate::from_sat_per_kwu(min_feerate), ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate), wallet);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingContribution { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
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
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_splice_in_inputs(this_arg: &crate::lightning::ln::funding::FundingTemplate, mut inputs: crate::c_types::derived::CVec_ConfirmedUtxoZ, mut min_feerate: u64, mut max_feerate: u64) -> crate::c_types::derived::CResult_FundingContributionFundingContributionErrorZ {
	let mut local_inputs = Vec::new(); for mut item in inputs.into_rust().drain(..) { local_inputs.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().splice_in_inputs(local_inputs, ::bitcoin::FeeRate::from_sat_per_kwu(min_feerate), ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingContribution { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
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
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_splice_out(this_arg: &crate::lightning::ln::funding::FundingTemplate, mut outputs: crate::c_types::derived::CVec_TxOutZ, mut min_feerate: u64, mut max_feerate: u64) -> crate::c_types::derived::CResult_FundingContributionFundingContributionErrorZ {
	let mut local_outputs = Vec::new(); for mut item in outputs.into_rust().drain(..) { local_outputs.push( { item.into_rust() }); };
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().splice_out(local_outputs, ::bitcoin::FeeRate::from_sat_per_kwu(min_feerate), ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingContribution { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
}

/// Creates a [`FundingContribution`] for an RBF (Replace-By-Fee) attempt on a pending splice.
///
/// This is the synchronous variant of [`FundingTemplate::rbf_prior_contribution`]; `feerate`,
/// `max_feerate`, and `wallet` have the same meaning.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingTemplate_rbf_prior_contribution_sync(this_arg: &crate::lightning::ln::funding::FundingTemplate, mut feerate: crate::c_types::derived::COption_u64Z, mut max_feerate: u64, mut wallet: crate::lightning::util::wallet_utils::CoinSelectionSourceSync) -> crate::c_types::derived::CResult_FundingContributionFundingContributionErrorZ {
	let mut local_feerate = { /*feerate*/ let feerate_opt = feerate; if feerate_opt.is_none() { None } else { Some({ { ::bitcoin::FeeRate::from_sat_per_kwu({ feerate_opt.take() }) }})} };
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().rbf_prior_contribution_sync(local_feerate, ::bitcoin::FeeRate::from_sat_per_kwu(max_feerate), wallet);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingContribution { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
}


use lightning::ln::funding::FundingContribution as nativeFundingContributionImport;
pub(crate) type nativeFundingContribution = nativeFundingContributionImport;

/// The components of a funding transaction contributed by one party.
#[must_use]
#[repr(C)]
pub struct FundingContribution {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeFundingContribution,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for FundingContribution {
	type Target = nativeFundingContribution;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for FundingContribution { }
unsafe impl core::marker::Sync for FundingContribution { }
impl Drop for FundingContribution {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeFundingContribution>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the FundingContribution, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn FundingContribution_free(this_obj: FundingContribution) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingContribution_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeFundingContribution) };
}
#[allow(unused)]
impl FundingContribution {
	pub(crate) fn get_native_ref(&self) -> &'static nativeFundingContribution {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeFundingContribution {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeFundingContribution {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a FundingContribution object
pub extern "C" fn FundingContribution_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::ln::funding::FundingContribution }).into()}
impl Clone for FundingContribution {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeFundingContribution>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingContribution_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeFundingContribution) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the FundingContribution
pub extern "C" fn FundingContribution_clone(orig: &FundingContribution) -> FundingContribution {
	Clone::clone(orig)
}
/// Generates a non-cryptographic 64-bit hash of the FundingContribution.
#[no_mangle]
pub extern "C" fn FundingContribution_hash(o: &FundingContribution) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
#[no_mangle]
/// Serialize the FundingContribution object into a byte array which can be read by FundingContribution_read
pub extern "C" fn FundingContribution_write(obj: &crate::lightning::ln::funding::FundingContribution) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn FundingContribution_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::ln::funding::nativeFundingContribution) })
}
#[no_mangle]
/// Read a FundingContribution from a byte array, created by FundingContribution_write
pub extern "C" fn FundingContribution_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_FundingContributionDecodeErrorZ {
	let res: Result<lightning::ln::funding::FundingContribution, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingContribution { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// The positive value added to the channel after explicit outputs and fees.
///
/// This saturates at zero for net-negative contributions. See [`Self::net_value`] for the full
/// signed contribution to the channel.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_value_added(this_arg: &crate::lightning::ln::funding::FundingContribution) -> u64 {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.value_added();
	ret.to_sat()
}

/// Returns the estimated on-chain fee this contribution is responsible for paying.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_estimated_fee(this_arg: &crate::lightning::ln::funding::FundingContribution) -> u64 {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.estimated_fee();
	ret.to_sat()
}

/// Returns the inputs included in this contribution.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_inputs(this_arg: &crate::lightning::ln::funding::FundingContribution) -> crate::c_types::derived::CVec_ConfirmedUtxoZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.inputs();
	let mut local_ret_clone = Vec::new(); local_ret_clone.extend_from_slice(ret); let mut ret = local_ret_clone; let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
	local_ret.into()
}

/// Returns the outputs (e.g., withdrawal destinations) included in this contribution.
///
/// This does not include the change output; see [`FundingContribution::change_output`].
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_outputs(this_arg: &crate::lightning::ln::funding::FundingContribution) -> crate::c_types::derived::CVec_TxOutZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.outputs();
	let mut local_ret_clone = Vec::new(); local_ret_clone.extend_from_slice(ret); let mut ret = local_ret_clone; let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { crate::c_types::TxOut::from_rust(&item) }); };
	local_ret.into()
}

/// Returns the change output included in this contribution, if any.
///
/// When coin selection provides more value than needed for the funding contribution and fees,
/// the surplus is returned to the wallet via this change output.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_change_output(this_arg: &crate::lightning::ln::funding::FundingContribution) -> crate::c_types::derived::COption_TxOutZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.change_output();
	let mut local_ret = if ret.is_none() { crate::c_types::derived::COption_TxOutZ::None } else { crate::c_types::derived::COption_TxOutZ::Some(/* WARNING: CLONING CONVERSION HERE! &Option<Enum> is otherwise un-expressable. */ { crate::c_types::TxOut::from_rust(&(*ret.as_ref().unwrap()).clone()) }) };
	local_ret
}

/// Returns the inputs this contribution reserved for itself: those included in it other than
/// any inherited from a splice attempt that remains pending. These are what a failure of this
/// contribution releases through [`Event::DiscardFunding`], and so what must be reserved again
/// before retrying with it.
///
/// [`Event::DiscardFunding`]: crate::events::Event::DiscardFunding
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_reserved_inputs(this_arg: &crate::lightning::ln::funding::FundingContribution) -> crate::c_types::derived::CVec_ConfirmedUtxoZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.reserved_inputs().cloned().collect::<Vec<_>>();
	let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { crate::lightning::util::wallet_utils::ConfirmedUtxo { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
	local_ret.into()
}

/// Returns the outputs this contribution reserved for itself, including any change output:
/// those included in it other than any inherited from a splice attempt that remains pending.
/// These are what a failure of this contribution releases through [`Event::DiscardFunding`],
/// and so what must be reserved again before retrying with it.
///
/// [`Event::DiscardFunding`]: crate::events::Event::DiscardFunding
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_reserved_outputs(this_arg: &crate::lightning::ln::funding::FundingContribution) -> crate::c_types::derived::CVec_TxOutZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.reserved_outputs().cloned().collect::<Vec<_>>();
	let mut local_ret = Vec::new(); for mut item in ret.drain(..) { local_ret.push( { crate::c_types::TxOut::from_rust(&item) }); };
	local_ret.into()
}

/// Returns the fee rate used to select `inputs` (the minimum feerate).
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_feerate(this_arg: &crate::lightning::ln::funding::FundingContribution) -> u64 {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.feerate();
	ret.to_sat_per_kwu()
}

/// Returns the maximum fee rate this contribution will accept as acceptor before rejecting
/// the splice.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_max_feerate(this_arg: &crate::lightning::ln::funding::FundingContribution) -> u64 {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.max_feerate();
	ret.to_sat_per_kwu()
}

/// The net value contributed to a channel by the splice.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingContribution_net_value(this_arg: &crate::lightning::ln::funding::FundingContribution) -> i64 {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.net_value();
	ret.to_sat()
}


use lightning::ln::funding::FundingBuilder as nativeFundingBuilderImport;
pub(crate) type nativeFundingBuilder = nativeFundingBuilderImport;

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
#[must_use]
#[repr(C)]
pub struct FundingBuilder {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeFundingBuilder,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for FundingBuilder {
	type Target = nativeFundingBuilder;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for FundingBuilder { }
unsafe impl core::marker::Sync for FundingBuilder { }
impl Drop for FundingBuilder {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeFundingBuilder>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the FundingBuilder, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn FundingBuilder_free(this_obj: FundingBuilder) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingBuilder_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeFundingBuilder) };
}
#[allow(unused)]
impl FundingBuilder {
	pub(crate) fn get_native_ref(&self) -> &'static nativeFundingBuilder {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeFundingBuilder {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeFundingBuilder {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a FundingBuilder object
pub extern "C" fn FundingBuilder_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::ln::funding::FundingBuilder }).into()}
impl Clone for FundingBuilder {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeFundingBuilder>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingBuilder_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeFundingBuilder) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the FundingBuilder
pub extern "C" fn FundingBuilder_clone(orig: &FundingBuilder) -> FundingBuilder {
	Clone::clone(orig)
}
/// Checks if two FundingBuilders contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn FundingBuilder_eq(a: &FundingBuilder, b: &FundingBuilder) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning::ln::funding::SyncFundingBuilder as nativeSyncFundingBuilderImport;
pub(crate) type nativeSyncFundingBuilder = nativeSyncFundingBuilderImport<crate::lightning::util::wallet_utils::CoinSelectionSourceSync, >;

/// A [`FundingBuilder`] with an attached synchronous [`CoinSelectionSourceSync`].
///
/// Created by [`FundingBuilder::with_coin_selection_source_sync`]. The attached wallet is only
/// used if the request cannot be satisfied by reusing a prior contribution, by using only
/// manually selected inputs, or by building a pure splice-out directly.
#[must_use]
#[repr(C)]
pub struct SyncFundingBuilder {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeSyncFundingBuilder,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for SyncFundingBuilder {
	type Target = nativeSyncFundingBuilder;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for SyncFundingBuilder { }
unsafe impl core::marker::Sync for SyncFundingBuilder { }
impl Drop for SyncFundingBuilder {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeSyncFundingBuilder>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the SyncFundingBuilder, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn SyncFundingBuilder_free(this_obj: SyncFundingBuilder) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SyncFundingBuilder_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeSyncFundingBuilder) };
}
#[allow(unused)]
impl SyncFundingBuilder {
	pub(crate) fn get_native_ref(&self) -> &'static nativeSyncFundingBuilder {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeSyncFundingBuilder {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeSyncFundingBuilder {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// Get a string which allows debug introspection of a SyncFundingBuilder object
pub extern "C" fn SyncFundingBuilder_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::ln::funding::SyncFundingBuilder }).into()}
impl Clone for SyncFundingBuilder {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeSyncFundingBuilder>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn SyncFundingBuilder_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeSyncFundingBuilder) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the SyncFundingBuilder
pub extern "C" fn SyncFundingBuilder_clone(orig: &SyncFundingBuilder) -> SyncFundingBuilder {
	Clone::clone(orig)
}
/// Attaches a synchronous [`CoinSelectionSourceSync`] for later use.
///
/// The wallet is only consulted if [`SyncFundingBuilder::build`] cannot satisfy the request by
/// reusing a prior contribution, by using only manually selected inputs, or by constructing a
/// pure splice-out directly.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_with_coin_selection_source_sync(this_arg: &crate::lightning::ln::funding::FundingBuilder, mut wallet: crate::lightning::util::wallet_utils::CoinSelectionSourceSync) -> crate::lightning::ln::funding::SyncFundingBuilder {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().with_coin_selection_source_sync(wallet);
	crate::lightning::ln::funding::SyncFundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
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
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_add_input(this_arg: &crate::lightning::ln::funding::FundingBuilder, mut input: crate::lightning::util::wallet_utils::ConfirmedUtxo) -> crate::c_types::derived::CResult_FundingBuilderFundingContributionErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().add_input(*unsafe { Box::from_raw(input.take_inner()) });
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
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
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_add_inputs(this_arg: &crate::lightning::ln::funding::FundingBuilder, mut inputs: crate::c_types::derived::CVec_ConfirmedUtxoZ) -> crate::c_types::derived::CResult_FundingBuilderFundingContributionErrorZ {
	let mut local_inputs = Vec::new(); for mut item in inputs.into_rust().drain(..) { local_inputs.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().add_inputs(local_inputs);
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
}

/// Removes all manually selected inputs whose outpoint matches `outpoint`.
///
/// Returns [`FundingContributionError::InvalidSpliceValue`] if the builder already has a
/// coin-selected value request.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_remove_input(this_arg: &crate::lightning::ln::funding::FundingBuilder, mut outpoint: crate::lightning::chain::transaction::OutPoint) -> crate::c_types::derived::CResult_FundingBuilderFundingContributionErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().remove_input(&crate::c_types::C_to_bitcoin_outpoint(outpoint));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
}

/// Adds a withdrawal output to the request.
///
/// `output` is appended to the current set of explicit outputs. If the builder was seeded from
/// a prior contribution, this adds an additional withdrawal on top of the prior outputs. This
/// does not affect any change output derived when the contribution is built.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_add_output(this_arg: &crate::lightning::ln::funding::FundingBuilder, mut output: crate::c_types::TxOut) -> crate::lightning::ln::funding::FundingBuilder {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().add_output(output.into_rust());
	crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Adds withdrawal outputs to the request.
///
/// `outputs` are appended to the current set of explicit outputs. If the builder was seeded
/// from a prior contribution, this adds additional withdrawals on top of the prior outputs.
/// This does not affect any change output derived when the contribution is built.
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_add_outputs(this_arg: &crate::lightning::ln::funding::FundingBuilder, mut outputs: crate::c_types::derived::CVec_TxOutZ) -> crate::lightning::ln::funding::FundingBuilder {
	let mut local_outputs = Vec::new(); for mut item in outputs.into_rust().drain(..) { local_outputs.push( { item.into_rust() }); };
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().add_outputs(local_outputs);
	crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Removes all explicit withdrawal outputs whose script pubkey matches `script_pubkey`.
///
/// This only affects outputs returned by [`FundingContribution::outputs`]; it never removes the
/// change output returned by [`FundingContribution::change_output`].
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_remove_outputs(this_arg: &crate::lightning::ln::funding::FundingBuilder, mut script_pubkey: crate::c_types::derived::CVec_u8Z) -> crate::lightning::ln::funding::FundingBuilder {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().remove_outputs(&::bitcoin::script::ScriptBuf::from(script_pubkey.into_rust()));
	crate::lightning::ln::funding::FundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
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
#[must_use]
#[no_mangle]
pub extern "C" fn FundingBuilder_build(this_arg: &crate::lightning::ln::funding::FundingBuilder) -> crate::c_types::derived::CResult_FundingContributionFundingContributionErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().build();
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingContribution { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
}

/// Adds a withdrawal output to the request.
///
/// `output` is appended to the current set of explicit outputs. If the builder was seeded from
/// a prior contribution, this adds an additional withdrawal on top of the prior outputs. This
/// does not affect any change output derived when the contribution is built.
#[must_use]
#[no_mangle]
pub extern "C" fn SyncFundingBuilder_add_output(this_arg: &crate::lightning::ln::funding::SyncFundingBuilder, mut output: crate::c_types::TxOut) -> crate::lightning::ln::funding::SyncFundingBuilder {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().add_output(output.into_rust());
	crate::lightning::ln::funding::SyncFundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Adds withdrawal outputs to the request.
///
/// `outputs` are appended to the current set of explicit outputs. If the builder was seeded
/// from a prior contribution, this adds additional withdrawals on top of the prior outputs.
/// This does not affect any change output derived when the contribution is built.
#[must_use]
#[no_mangle]
pub extern "C" fn SyncFundingBuilder_add_outputs(this_arg: &crate::lightning::ln::funding::SyncFundingBuilder, mut outputs: crate::c_types::derived::CVec_TxOutZ) -> crate::lightning::ln::funding::SyncFundingBuilder {
	let mut local_outputs = Vec::new(); for mut item in outputs.into_rust().drain(..) { local_outputs.push( { item.into_rust() }); };
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().add_outputs(local_outputs);
	crate::lightning::ln::funding::SyncFundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
}

/// Removes all explicit withdrawal outputs whose script pubkey matches `script_pubkey`.
///
/// This only affects outputs returned by [`FundingContribution::outputs`]; it never removes the
/// change output returned by [`FundingContribution::change_output`].
#[must_use]
#[no_mangle]
pub extern "C" fn SyncFundingBuilder_remove_outputs(this_arg: &crate::lightning::ln::funding::SyncFundingBuilder, mut script_pubkey: crate::c_types::derived::CVec_u8Z) -> crate::lightning::ln::funding::SyncFundingBuilder {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().remove_outputs(&::bitcoin::script::ScriptBuf::from(script_pubkey.into_rust()));
	crate::lightning::ln::funding::SyncFundingBuilder { inner: ObjOps::heap_alloc(ret), is_owned: true }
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
#[must_use]
#[no_mangle]
pub extern "C" fn SyncFundingBuilder_add_value(this_arg: &crate::lightning::ln::funding::SyncFundingBuilder, mut value: u64) -> crate::c_types::derived::CResult_SyncFundingBuilderFundingContributionErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().add_value(::bitcoin::amount::Amount::from_sat(value));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::SyncFundingBuilder { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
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
#[must_use]
#[no_mangle]
pub extern "C" fn SyncFundingBuilder_remove_value(this_arg: &crate::lightning::ln::funding::SyncFundingBuilder, mut value: u64) -> crate::c_types::derived::CResult_SyncFundingBuilderFundingContributionErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().remove_value(::bitcoin::amount::Amount::from_sat(value));
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::SyncFundingBuilder { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
}

/// Builds a [`FundingContribution`], using the attached synchronous wallet only when needed.
///
/// If the request can be satisfied by reusing or amending a prior contribution, or by building
/// a pure splice-out directly, or by using only manually selected inputs, the attached wallet is
/// ignored.
#[must_use]
#[no_mangle]
pub extern "C" fn SyncFundingBuilder_build(this_arg: &crate::lightning::ln::funding::SyncFundingBuilder) -> crate::c_types::derived::CResult_FundingContributionFundingContributionErrorZ {
	let mut ret = unsafe { &*ObjOps::untweak_ptr(this_arg.inner) }.clone().build();
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::ln::funding::FundingContribution { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::funding::FundingContributionError::native_into(e) }).into() };
	local_ret
}

