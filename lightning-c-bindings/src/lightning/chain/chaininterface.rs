// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Traits and utility impls which allow other parts of rust-lightning to interact with the
//! blockchain.
//!
//! Includes traits for monitoring and receiving notifications of new blocks and block
//! disconnections, transaction broadcasting, and feerate information requests.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

/// Represents the class of transaction being broadcast.
///
/// This is used to provide context about the type of transaction being broadcast, which may be
/// useful for logging, filtering, or prioritization purposes.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum TransactionType {
	/// A funding transaction establishing a new channel.
	///
	/// If we initiated the channel the transaction given to
	/// [`ChannelManager::funding_transaction_generated`] will be broadcast with this type.
	///
	/// This type is also used when re-broadcasting a channel's current funding transaction while
	/// it has not yet confirmed. This includes an interactively-negotiated funding transaction
	/// (e.g., a splice) once `splice_locked` has been exchanged -- which may happen prior to
	/// confirmation on 0-conf channels -- even though its initial broadcast used
	/// [`TransactionType::InteractiveFunding`]. Consumers classifying broadcasts should therefore
	/// match transactions by txid rather than relying on the type alone.
	///
	/// [`ChannelManager::funding_transaction_generated`]: crate::ln::channelmanager::ChannelManager::funding_transaction_generated
	Funding {
		/// The counterparty node IDs and channel IDs of the channels being funded.
		///
		/// A single funding transaction may establish multiple channels when using batch funding.
		channels: crate::c_types::derived::CVec_C2Tuple_PublicKeyChannelIdZZ,
	},
	/// A transaction cooperatively closing a channel.
	///
	/// A transaction of this type will be broadcast when cooperatively closing a channel via
	/// [`ChannelManager::close_channel`] or if the counterparty closes the channel.
	///
	/// [`ChannelManager::close_channel`]: crate::ln::channelmanager::ChannelManager::close_channel
	CooperativeClose {
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: crate::c_types::PublicKey,
		/// The ID of the channel being closed.
		channel_id: crate::lightning::ln::types::ChannelId,
	},
	/// A transaction being broadcast to force-close the channel.
	///
	/// A transaction of this type will be broadcast when unilaterally closing a channel via
	/// [`ChannelManager::force_close_broadcasting_latest_txn`] or if the counterparty force-closes
	/// the channel.
	///
	/// [`ChannelManager::force_close_broadcasting_latest_txn`]: crate::ln::channelmanager::ChannelManager::force_close_broadcasting_latest_txn
	UnilateralClose {
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: crate::c_types::PublicKey,
		/// The ID of the channel being force-closed.
		channel_id: crate::lightning::ln::types::ChannelId,
	},
	/// An anchor bumping transaction used for CPFP fee-bumping a closing transaction.
	///
	/// This will be broadcast after an anchor channel has been closed. See
	/// [`BumpTransactionEvent`] for more information.
	///
	/// [`BumpTransactionEvent`]: crate::events::bump_transaction::BumpTransactionEvent
	AnchorBump {
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: crate::c_types::PublicKey,
		/// The ID of the channel whose closing transaction is being fee-bumped.
		channel_id: crate::lightning::ln::types::ChannelId,
	},
	/// A transaction which is resolving an output spendable by both us and our counterparty.
	///
	/// When a channel closes via the unilateral close path, there may be transaction outputs which
	/// are spendable by either our counterparty or us and represent some lightning state. In order
	/// to resolve that state, the [`ChannelMonitor`] will spend any such outputs, ensuring funds
	/// are only available to us prior to generating an [`Event::SpendableOutputs`]. This
	/// transaction is one such transaction - resolving in-flight HTLCs or punishing our
	/// counterparty if they broadcasted an outdated state.
	///
	/// [`ChannelMonitor`]: crate::chain::ChannelMonitor
	/// [`Event::SpendableOutputs`]: crate::events::Event::SpendableOutputs
	Claim {
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: crate::c_types::PublicKey,
		/// The ID of the channel from which outputs are being claimed.
		channel_id: crate::lightning::ln::types::ChannelId,
	},
	/// A transaction generated by the [`OutputSweeper`], sweeping [`SpendableOutputDescriptor`]s
	/// to the user's wallet.
	///
	/// [`OutputSweeper`]: crate::util::sweep::OutputSweeper
	/// [`SpendableOutputDescriptor`]: crate::sign::SpendableOutputDescriptor
	Sweep {
		/// The counterparty node IDs and channel IDs from which outputs are being swept, if known.
		///
		/// A single sweep transaction may aggregate outputs from multiple channels.
		channels: crate::c_types::derived::CVec_C2Tuple_PublicKeyChannelIdZZ,
	},
	/// An interactively-negotiated funding transaction.
	///
	/// A transaction of this type will be broadcast as a result of a
	/// [`ChannelManager::splice_channel`] operation, or (once supported) V2 (dual-funded) channel
	/// establishment. The same variant is used for batches of either or both.
	///
	/// This type is only used when the transaction is first broadcast, i.e., when the interactive
	/// negotiation completes with the exchange of `tx_signatures`. If the transaction is later
	/// re-broadcast because it has not yet confirmed (e.g., after a splice is locked on a 0-conf
	/// channel), [`TransactionType::Funding`] is used instead.
	///
	/// [`ChannelManager::splice_channel`]: crate::ln::channelmanager::ChannelManager::splice_channel
	InteractiveFunding {
		/// Every negotiated candidate for this funding in order: the original negotiation
		/// followed by any RBF replacements. The last entry is the candidate being broadcast.
		candidates: crate::c_types::derived::CVec_FundingCandidateZ,
	},
}
use lightning::chain::chaininterface::TransactionType as TransactionTypeImport;
pub(crate) type nativeTransactionType = TransactionTypeImport;

impl TransactionType {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeTransactionType {
		match self {
			TransactionType::Funding {ref channels, } => {
				let mut channels_nonref = Clone::clone(channels);
				let mut local_channels_nonref = Vec::new(); for mut item in channels_nonref.into_rust().drain(..) { local_channels_nonref.push( { let (mut orig_channels_nonref_0_0, mut orig_channels_nonref_0_1) = item.to_rust(); let mut local_channels_nonref_0 = (orig_channels_nonref_0_0.into_rust(), *unsafe { Box::from_raw(orig_channels_nonref_0_1.take_inner()) }); local_channels_nonref_0 }); };
				nativeTransactionType::Funding {
					channels: local_channels_nonref,
				}
			},
			TransactionType::CooperativeClose {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				nativeTransactionType::CooperativeClose {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id_nonref.take_inner()) },
				}
			},
			TransactionType::UnilateralClose {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				nativeTransactionType::UnilateralClose {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id_nonref.take_inner()) },
				}
			},
			TransactionType::AnchorBump {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				nativeTransactionType::AnchorBump {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id_nonref.take_inner()) },
				}
			},
			TransactionType::Claim {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				nativeTransactionType::Claim {
					counterparty_node_id: counterparty_node_id_nonref.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id_nonref.take_inner()) },
				}
			},
			TransactionType::Sweep {ref channels, } => {
				let mut channels_nonref = Clone::clone(channels);
				let mut local_channels_nonref = Vec::new(); for mut item in channels_nonref.into_rust().drain(..) { local_channels_nonref.push( { let (mut orig_channels_nonref_0_0, mut orig_channels_nonref_0_1) = item.to_rust(); let mut local_channels_nonref_0 = (orig_channels_nonref_0_0.into_rust(), *unsafe { Box::from_raw(orig_channels_nonref_0_1.take_inner()) }); local_channels_nonref_0 }); };
				nativeTransactionType::Sweep {
					channels: local_channels_nonref,
				}
			},
			TransactionType::InteractiveFunding {ref candidates, } => {
				let mut candidates_nonref = Clone::clone(candidates);
				let mut local_candidates_nonref = Vec::new(); for mut item in candidates_nonref.into_rust().drain(..) { local_candidates_nonref.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
				nativeTransactionType::InteractiveFunding {
					candidates: local_candidates_nonref,
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeTransactionType {
		match self {
			TransactionType::Funding {mut channels, } => {
				let mut local_channels = Vec::new(); for mut item in channels.into_rust().drain(..) { local_channels.push( { let (mut orig_channels_0_0, mut orig_channels_0_1) = item.to_rust(); let mut local_channels_0 = (orig_channels_0_0.into_rust(), *unsafe { Box::from_raw(orig_channels_0_1.take_inner()) }); local_channels_0 }); };
				nativeTransactionType::Funding {
					channels: local_channels,
				}
			},
			TransactionType::CooperativeClose {mut counterparty_node_id, mut channel_id, } => {
				nativeTransactionType::CooperativeClose {
					counterparty_node_id: counterparty_node_id.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id.take_inner()) },
				}
			},
			TransactionType::UnilateralClose {mut counterparty_node_id, mut channel_id, } => {
				nativeTransactionType::UnilateralClose {
					counterparty_node_id: counterparty_node_id.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id.take_inner()) },
				}
			},
			TransactionType::AnchorBump {mut counterparty_node_id, mut channel_id, } => {
				nativeTransactionType::AnchorBump {
					counterparty_node_id: counterparty_node_id.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id.take_inner()) },
				}
			},
			TransactionType::Claim {mut counterparty_node_id, mut channel_id, } => {
				nativeTransactionType::Claim {
					counterparty_node_id: counterparty_node_id.into_rust(),
					channel_id: *unsafe { Box::from_raw(channel_id.take_inner()) },
				}
			},
			TransactionType::Sweep {mut channels, } => {
				let mut local_channels = Vec::new(); for mut item in channels.into_rust().drain(..) { local_channels.push( { let (mut orig_channels_0_0, mut orig_channels_0_1) = item.to_rust(); let mut local_channels_0 = (orig_channels_0_0.into_rust(), *unsafe { Box::from_raw(orig_channels_0_1.take_inner()) }); local_channels_0 }); };
				nativeTransactionType::Sweep {
					channels: local_channels,
				}
			},
			TransactionType::InteractiveFunding {mut candidates, } => {
				let mut local_candidates = Vec::new(); for mut item in candidates.into_rust().drain(..) { local_candidates.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
				nativeTransactionType::InteractiveFunding {
					candidates: local_candidates,
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &TransactionTypeImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeTransactionType) };
		match native {
			nativeTransactionType::Funding {ref channels, } => {
				let mut channels_nonref = Clone::clone(channels);
				let mut local_channels_nonref = Vec::new(); for mut item in channels_nonref.drain(..) { local_channels_nonref.push( { let (mut orig_channels_nonref_0_0, mut orig_channels_nonref_0_1) = item; let mut local_channels_nonref_0 = (crate::c_types::PublicKey::from_rust(&orig_channels_nonref_0_0), crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(orig_channels_nonref_0_1), is_owned: true }).into(); local_channels_nonref_0 }); };
				TransactionType::Funding {
					channels: local_channels_nonref.into(),
				}
			},
			nativeTransactionType::CooperativeClose {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				TransactionType::CooperativeClose {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id_nonref), is_owned: true },
				}
			},
			nativeTransactionType::UnilateralClose {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				TransactionType::UnilateralClose {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id_nonref), is_owned: true },
				}
			},
			nativeTransactionType::AnchorBump {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				TransactionType::AnchorBump {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id_nonref), is_owned: true },
				}
			},
			nativeTransactionType::Claim {ref counterparty_node_id, ref channel_id, } => {
				let mut counterparty_node_id_nonref = Clone::clone(counterparty_node_id);
				let mut channel_id_nonref = Clone::clone(channel_id);
				TransactionType::Claim {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id_nonref),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id_nonref), is_owned: true },
				}
			},
			nativeTransactionType::Sweep {ref channels, } => {
				let mut channels_nonref = Clone::clone(channels);
				let mut local_channels_nonref = Vec::new(); for mut item in channels_nonref.drain(..) { local_channels_nonref.push( { let (mut orig_channels_nonref_0_0, mut orig_channels_nonref_0_1) = item; let mut local_channels_nonref_0 = (crate::c_types::PublicKey::from_rust(&orig_channels_nonref_0_0), crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(orig_channels_nonref_0_1), is_owned: true }).into(); local_channels_nonref_0 }); };
				TransactionType::Sweep {
					channels: local_channels_nonref.into(),
				}
			},
			nativeTransactionType::InteractiveFunding {ref candidates, } => {
				let mut candidates_nonref = Clone::clone(candidates);
				let mut local_candidates_nonref = Vec::new(); for mut item in candidates_nonref.drain(..) { local_candidates_nonref.push( { crate::lightning::chain::chaininterface::FundingCandidate { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
				TransactionType::InteractiveFunding {
					candidates: local_candidates_nonref.into(),
				}
			},
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeTransactionType) -> Self {
		match native {
			nativeTransactionType::Funding {mut channels, } => {
				let mut local_channels = Vec::new(); for mut item in channels.drain(..) { local_channels.push( { let (mut orig_channels_0_0, mut orig_channels_0_1) = item; let mut local_channels_0 = (crate::c_types::PublicKey::from_rust(&orig_channels_0_0), crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(orig_channels_0_1), is_owned: true }).into(); local_channels_0 }); };
				TransactionType::Funding {
					channels: local_channels.into(),
				}
			},
			nativeTransactionType::CooperativeClose {mut counterparty_node_id, mut channel_id, } => {
				TransactionType::CooperativeClose {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id), is_owned: true },
				}
			},
			nativeTransactionType::UnilateralClose {mut counterparty_node_id, mut channel_id, } => {
				TransactionType::UnilateralClose {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id), is_owned: true },
				}
			},
			nativeTransactionType::AnchorBump {mut counterparty_node_id, mut channel_id, } => {
				TransactionType::AnchorBump {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id), is_owned: true },
				}
			},
			nativeTransactionType::Claim {mut counterparty_node_id, mut channel_id, } => {
				TransactionType::Claim {
					counterparty_node_id: crate::c_types::PublicKey::from_rust(&counterparty_node_id),
					channel_id: crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(channel_id), is_owned: true },
				}
			},
			nativeTransactionType::Sweep {mut channels, } => {
				let mut local_channels = Vec::new(); for mut item in channels.drain(..) { local_channels.push( { let (mut orig_channels_0_0, mut orig_channels_0_1) = item; let mut local_channels_0 = (crate::c_types::PublicKey::from_rust(&orig_channels_0_0), crate::lightning::ln::types::ChannelId { inner: ObjOps::heap_alloc(orig_channels_0_1), is_owned: true }).into(); local_channels_0 }); };
				TransactionType::Sweep {
					channels: local_channels.into(),
				}
			},
			nativeTransactionType::InteractiveFunding {mut candidates, } => {
				let mut local_candidates = Vec::new(); for mut item in candidates.drain(..) { local_candidates.push( { crate::lightning::chain::chaininterface::FundingCandidate { inner: ObjOps::heap_alloc(item), is_owned: true } }); };
				TransactionType::InteractiveFunding {
					candidates: local_candidates.into(),
				}
			},
		}
	}
}
/// Frees any resources used by the TransactionType
#[no_mangle]
pub extern "C" fn TransactionType_free(this_ptr: TransactionType) { }
/// Creates a copy of the TransactionType
#[no_mangle]
pub extern "C" fn TransactionType_clone(orig: &TransactionType) -> TransactionType {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn TransactionType_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const TransactionType)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn TransactionType_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut TransactionType) };
}
#[no_mangle]
/// Utility method to constructs a new Funding-variant TransactionType
pub extern "C" fn TransactionType_funding(channels: crate::c_types::derived::CVec_C2Tuple_PublicKeyChannelIdZZ) -> TransactionType {
	TransactionType::Funding {
		channels,
	}
}
#[no_mangle]
/// Utility method to constructs a new CooperativeClose-variant TransactionType
pub extern "C" fn TransactionType_cooperative_close(counterparty_node_id: crate::c_types::PublicKey, channel_id: crate::lightning::ln::types::ChannelId) -> TransactionType {
	TransactionType::CooperativeClose {
		counterparty_node_id,
		channel_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new UnilateralClose-variant TransactionType
pub extern "C" fn TransactionType_unilateral_close(counterparty_node_id: crate::c_types::PublicKey, channel_id: crate::lightning::ln::types::ChannelId) -> TransactionType {
	TransactionType::UnilateralClose {
		counterparty_node_id,
		channel_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new AnchorBump-variant TransactionType
pub extern "C" fn TransactionType_anchor_bump(counterparty_node_id: crate::c_types::PublicKey, channel_id: crate::lightning::ln::types::ChannelId) -> TransactionType {
	TransactionType::AnchorBump {
		counterparty_node_id,
		channel_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new Claim-variant TransactionType
pub extern "C" fn TransactionType_claim(counterparty_node_id: crate::c_types::PublicKey, channel_id: crate::lightning::ln::types::ChannelId) -> TransactionType {
	TransactionType::Claim {
		counterparty_node_id,
		channel_id,
	}
}
#[no_mangle]
/// Utility method to constructs a new Sweep-variant TransactionType
pub extern "C" fn TransactionType_sweep(channels: crate::c_types::derived::CVec_C2Tuple_PublicKeyChannelIdZZ) -> TransactionType {
	TransactionType::Sweep {
		channels,
	}
}
#[no_mangle]
/// Utility method to constructs a new InteractiveFunding-variant TransactionType
pub extern "C" fn TransactionType_interactive_funding(candidates: crate::c_types::derived::CVec_FundingCandidateZ) -> TransactionType {
	TransactionType::InteractiveFunding {
		candidates,
	}
}
/// Get a string which allows debug introspection of a TransactionType object
pub extern "C" fn TransactionType_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::chain::chaininterface::TransactionType }).into()}
/// Generates a non-cryptographic 64-bit hash of the TransactionType.
#[no_mangle]
pub extern "C" fn TransactionType_hash(o: &TransactionType) -> u64 {
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(&o.to_native(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two TransactionTypes contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn TransactionType_eq(a: &TransactionType, b: &TransactionType) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}

use lightning::chain::chaininterface::FundingCandidate as nativeFundingCandidateImport;
pub(crate) type nativeFundingCandidate = nativeFundingCandidateImport;

/// A single negotiated candidate within a [`TransactionType::InteractiveFunding`] broadcast.
///
/// The candidate is identified by its [`Txid`] and lists the channels participating in it. A
/// single candidate funds more than one channel only when batching splices and/or V2 channel
/// openings (not yet implemented).
#[must_use]
#[repr(C)]
pub struct FundingCandidate {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeFundingCandidate,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for FundingCandidate {
	type Target = nativeFundingCandidate;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for FundingCandidate { }
unsafe impl core::marker::Sync for FundingCandidate { }
impl Drop for FundingCandidate {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeFundingCandidate>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the FundingCandidate, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn FundingCandidate_free(this_obj: FundingCandidate) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingCandidate_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeFundingCandidate) };
}
#[allow(unused)]
impl FundingCandidate {
	pub(crate) fn get_native_ref(&self) -> &'static nativeFundingCandidate {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeFundingCandidate {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeFundingCandidate {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// The txid of this candidate.
#[no_mangle]
pub extern "C" fn FundingCandidate_get_txid(this_ptr: &FundingCandidate) -> *const [u8; 32] {
	let mut inner_val = &mut FundingCandidate::get_native_mut_ref(this_ptr).txid;
	inner_val.as_ref()
}
/// The txid of this candidate.
#[no_mangle]
pub extern "C" fn FundingCandidate_set_txid(this_ptr: &mut FundingCandidate, mut val: crate::c_types::ThirtyTwoBytes) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.txid = ::bitcoin::hash_types::Txid::from_slice(&val.data[..]).unwrap();
}
/// The channels participating in this candidate.
#[no_mangle]
pub extern "C" fn FundingCandidate_get_channels(this_ptr: &FundingCandidate) -> crate::c_types::derived::CVec_ChannelFundingZ {
	let mut inner_val = &mut FundingCandidate::get_native_mut_ref(this_ptr).channels;
	let mut local_inner_val = Vec::new(); for item in inner_val.iter() { local_inner_val.push( { crate::lightning::chain::chaininterface::ChannelFunding { inner: unsafe { ObjOps::nonnull_ptr_to_inner((item as *const lightning::chain::chaininterface::ChannelFunding<>) as *mut _) }, is_owned: false } }); };
	local_inner_val.into()
}
/// The channels participating in this candidate.
#[no_mangle]
pub extern "C" fn FundingCandidate_set_channels(this_ptr: &mut FundingCandidate, mut val: crate::c_types::derived::CVec_ChannelFundingZ) {
	let mut local_val = Vec::new(); for mut item in val.into_rust().drain(..) { local_val.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.channels = local_val;
}
/// Constructs a new FundingCandidate given each field
#[must_use]
#[no_mangle]
pub extern "C" fn FundingCandidate_new(mut txid_arg: crate::c_types::ThirtyTwoBytes, mut channels_arg: crate::c_types::derived::CVec_ChannelFundingZ) -> FundingCandidate {
	let mut local_channels_arg = Vec::new(); for mut item in channels_arg.into_rust().drain(..) { local_channels_arg.push( { *unsafe { Box::from_raw(item.take_inner()) } }); };
	FundingCandidate { inner: ObjOps::heap_alloc(nativeFundingCandidate {
		txid: ::bitcoin::hash_types::Txid::from_slice(&txid_arg.data[..]).unwrap(),
		channels: local_channels_arg,
	}), is_owned: true }
}
impl Clone for FundingCandidate {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeFundingCandidate>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingCandidate_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeFundingCandidate) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the FundingCandidate
pub extern "C" fn FundingCandidate_clone(orig: &FundingCandidate) -> FundingCandidate {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a FundingCandidate object
pub extern "C" fn FundingCandidate_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::chain::chaininterface::FundingCandidate }).into()}
/// Generates a non-cryptographic 64-bit hash of the FundingCandidate.
#[no_mangle]
pub extern "C" fn FundingCandidate_hash(o: &FundingCandidate) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two FundingCandidates contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn FundingCandidate_eq(a: &FundingCandidate, b: &FundingCandidate) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}

use lightning::chain::chaininterface::ChannelFunding as nativeChannelFundingImport;
pub(crate) type nativeChannelFunding = nativeChannelFundingImport;

/// Information about a single channel's participation in a [`FundingCandidate`].
#[must_use]
#[repr(C)]
pub struct ChannelFunding {
	/// A pointer to the opaque Rust object.

	/// Nearly everywhere, inner must be non-null, however in places where
	/// the Rust equivalent takes an Option, it may be set to null to indicate None.
	pub inner: *mut nativeChannelFunding,
	/// Indicates that this is the only struct which contains the same pointer.

	/// Rust functions which take ownership of an object provided via an argument require
	/// this to be true and invalidate the object pointed to by inner.
	pub is_owned: bool,
}

impl core::ops::Deref for ChannelFunding {
	type Target = nativeChannelFunding;
	fn deref(&self) -> &Self::Target { unsafe { &*ObjOps::untweak_ptr(self.inner) } }
}
unsafe impl core::marker::Send for ChannelFunding { }
unsafe impl core::marker::Sync for ChannelFunding { }
impl Drop for ChannelFunding {
	fn drop(&mut self) {
		if self.is_owned && !<*mut nativeChannelFunding>::is_null(self.inner) {
			let _ = unsafe { Box::from_raw(ObjOps::untweak_ptr(self.inner)) };
		}
	}
}
/// Frees any resources used by the ChannelFunding, if is_owned is set and inner is non-NULL.
#[no_mangle]
pub extern "C" fn ChannelFunding_free(this_obj: ChannelFunding) { }
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ChannelFunding_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut nativeChannelFunding) };
}
#[allow(unused)]
impl ChannelFunding {
	pub(crate) fn get_native_ref(&self) -> &'static nativeChannelFunding {
		unsafe { &*ObjOps::untweak_ptr(self.inner) }
	}
	pub(crate) fn get_native_mut_ref(&self) -> &'static mut nativeChannelFunding {
		unsafe { &mut *ObjOps::untweak_ptr(self.inner) }
	}
	/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy
	pub(crate) fn take_inner(mut self) -> *mut nativeChannelFunding {
		assert!(self.is_owned);
		let ret = ObjOps::untweak_ptr(self.inner);
		self.inner = core::ptr::null_mut();
		ret
	}
	pub(crate) fn as_ref_to(&self) -> Self {
		Self { inner: self.inner, is_owned: false }
	}
}
/// The `node_id` of the channel counterparty.
#[no_mangle]
pub extern "C" fn ChannelFunding_get_counterparty_node_id(this_ptr: &ChannelFunding) -> crate::c_types::PublicKey {
	let mut inner_val = &mut ChannelFunding::get_native_mut_ref(this_ptr).counterparty_node_id;
	crate::c_types::PublicKey::from_rust(&inner_val)
}
/// The `node_id` of the channel counterparty.
#[no_mangle]
pub extern "C" fn ChannelFunding_set_counterparty_node_id(this_ptr: &mut ChannelFunding, mut val: crate::c_types::PublicKey) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.counterparty_node_id = val.into_rust();
}
/// The ID of the channel.
#[no_mangle]
pub extern "C" fn ChannelFunding_get_channel_id(this_ptr: &ChannelFunding) -> crate::lightning::ln::types::ChannelId {
	let mut inner_val = &mut ChannelFunding::get_native_mut_ref(this_ptr).channel_id;
	crate::lightning::ln::types::ChannelId { inner: unsafe { ObjOps::nonnull_ptr_to_inner((inner_val as *const lightning::ln::types::ChannelId<>) as *mut _) }, is_owned: false }
}
/// The ID of the channel.
#[no_mangle]
pub extern "C" fn ChannelFunding_set_channel_id(this_ptr: &mut ChannelFunding, mut val: crate::lightning::ln::types::ChannelId) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.channel_id = *unsafe { Box::from_raw(val.take_inner()) };
}
/// Whether this channel is being newly established or is an existing channel being spliced.
#[no_mangle]
pub extern "C" fn ChannelFunding_get_purpose(this_ptr: &ChannelFunding) -> crate::lightning::chain::chaininterface::FundingPurpose {
	let mut inner_val = &mut ChannelFunding::get_native_mut_ref(this_ptr).purpose;
	crate::lightning::chain::chaininterface::FundingPurpose::from_native(inner_val)
}
/// Whether this channel is being newly established or is an existing channel being spliced.
#[no_mangle]
pub extern "C" fn ChannelFunding_set_purpose(this_ptr: &mut ChannelFunding, mut val: crate::lightning::chain::chaininterface::FundingPurpose) {
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.purpose = val.into_native();
}
/// The local node's contribution to this channel in this candidate, or `None` if we did
/// not contribute (e.g., a pure acceptor with zero value added, or a leading RBF round
/// before we began contributing).
///
/// Note that the return value (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn ChannelFunding_get_contribution(this_ptr: &ChannelFunding) -> crate::lightning::ln::funding::FundingContribution {
	let mut inner_val = &mut ChannelFunding::get_native_mut_ref(this_ptr).contribution;
	let mut local_inner_val = crate::lightning::ln::funding::FundingContribution { inner: unsafe { (if inner_val.is_none() { core::ptr::null() } else { ObjOps::nonnull_ptr_to_inner( { (inner_val.as_ref().unwrap()) }) } as *const lightning::ln::funding::FundingContribution<>) as *mut _ }, is_owned: false };
	local_inner_val
}
/// The local node's contribution to this channel in this candidate, or `None` if we did
/// not contribute (e.g., a pure acceptor with zero value added, or a leading RBF round
/// before we began contributing).
///
/// Note that val (or a relevant inner pointer) may be NULL or all-0s to represent None
#[no_mangle]
pub extern "C" fn ChannelFunding_set_contribution(this_ptr: &mut ChannelFunding, mut val: crate::lightning::ln::funding::FundingContribution) {
	let mut local_val = if val.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(val.take_inner()) } }) };
	unsafe { &mut *ObjOps::untweak_ptr(this_ptr.inner) }.contribution = local_val;
}
/// Constructs a new ChannelFunding given each field
///
/// Note that contribution_arg (or a relevant inner pointer) may be NULL or all-0s to represent None
#[must_use]
#[no_mangle]
pub extern "C" fn ChannelFunding_new(mut counterparty_node_id_arg: crate::c_types::PublicKey, mut channel_id_arg: crate::lightning::ln::types::ChannelId, mut purpose_arg: crate::lightning::chain::chaininterface::FundingPurpose, mut contribution_arg: crate::lightning::ln::funding::FundingContribution) -> ChannelFunding {
	let mut local_contribution_arg = if contribution_arg.inner.is_null() { None } else { Some( { *unsafe { Box::from_raw(contribution_arg.take_inner()) } }) };
	ChannelFunding { inner: ObjOps::heap_alloc(nativeChannelFunding {
		counterparty_node_id: counterparty_node_id_arg.into_rust(),
		channel_id: *unsafe { Box::from_raw(channel_id_arg.take_inner()) },
		purpose: purpose_arg.into_native(),
		contribution: local_contribution_arg,
	}), is_owned: true }
}
impl Clone for ChannelFunding {
	fn clone(&self) -> Self {
		Self {
			inner: if <*mut nativeChannelFunding>::is_null(self.inner) { core::ptr::null_mut() } else {
				ObjOps::heap_alloc(Clone::clone(unsafe { &*ObjOps::untweak_ptr(self.inner) })) },
			is_owned: true,
		}
	}
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ChannelFunding_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(Clone::clone(unsafe { &*(this_ptr as *const nativeChannelFunding) }))) as *mut c_void
}
#[no_mangle]
/// Creates a copy of the ChannelFunding
pub extern "C" fn ChannelFunding_clone(orig: &ChannelFunding) -> ChannelFunding {
	Clone::clone(orig)
}
/// Get a string which allows debug introspection of a ChannelFunding object
pub extern "C" fn ChannelFunding_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::chain::chaininterface::ChannelFunding }).into()}
/// Generates a non-cryptographic 64-bit hash of the ChannelFunding.
#[no_mangle]
pub extern "C" fn ChannelFunding_hash(o: &ChannelFunding) -> u64 {
	if o.inner.is_null() { return 0; }
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(o.get_native_ref(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two ChannelFundings contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
/// Two objects with NULL inner values will be considered "equal" here.
#[no_mangle]
pub extern "C" fn ChannelFunding_eq(a: &ChannelFunding, b: &ChannelFunding) -> bool {
	if a.inner == b.inner { return true; }
	if a.inner.is_null() || b.inner.is_null() { return false; }
	if a.get_native_ref() == b.get_native_ref() { true } else { false }
}
/// The role of a channel within a [`FundingCandidate`].
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum FundingPurpose {
	/// The channel is being newly established (V2 dual-funded open).
	Establishment,
	/// An existing channel is being spliced.
	Splice,
}
use lightning::chain::chaininterface::FundingPurpose as FundingPurposeImport;
pub(crate) type nativeFundingPurpose = FundingPurposeImport;

impl FundingPurpose {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeFundingPurpose {
		match self {
			FundingPurpose::Establishment => nativeFundingPurpose::Establishment,
			FundingPurpose::Splice => nativeFundingPurpose::Splice,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeFundingPurpose {
		match self {
			FundingPurpose::Establishment => nativeFundingPurpose::Establishment,
			FundingPurpose::Splice => nativeFundingPurpose::Splice,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &FundingPurposeImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeFundingPurpose) };
		match native {
			nativeFundingPurpose::Establishment => FundingPurpose::Establishment,
			nativeFundingPurpose::Splice => FundingPurpose::Splice,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeFundingPurpose) -> Self {
		match native {
			nativeFundingPurpose::Establishment => FundingPurpose::Establishment,
			nativeFundingPurpose::Splice => FundingPurpose::Splice,
		}
	}
}
/// Creates a copy of the FundingPurpose
#[no_mangle]
pub extern "C" fn FundingPurpose_clone(orig: &FundingPurpose) -> FundingPurpose {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingPurpose_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const FundingPurpose)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn FundingPurpose_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut FundingPurpose) };
}
#[no_mangle]
/// Utility method to constructs a new Establishment-variant FundingPurpose
pub extern "C" fn FundingPurpose_establishment() -> FundingPurpose {
	FundingPurpose::Establishment}
#[no_mangle]
/// Utility method to constructs a new Splice-variant FundingPurpose
pub extern "C" fn FundingPurpose_splice() -> FundingPurpose {
	FundingPurpose::Splice}
/// Get a string which allows debug introspection of a FundingPurpose object
pub extern "C" fn FundingPurpose_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::chain::chaininterface::FundingPurpose }).into()}
/// Generates a non-cryptographic 64-bit hash of the FundingPurpose.
#[no_mangle]
pub extern "C" fn FundingPurpose_hash(o: &FundingPurpose) -> u64 {
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(&o.to_native(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two FundingPurposes contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn FundingPurpose_eq(a: &FundingPurpose, b: &FundingPurpose) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
#[no_mangle]
/// Serialize the FundingCandidate object into a byte array which can be read by FundingCandidate_read
pub extern "C" fn FundingCandidate_write(obj: &crate::lightning::chain::chaininterface::FundingCandidate) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn FundingCandidate_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::chain::chaininterface::nativeFundingCandidate) })
}
#[no_mangle]
/// Read a FundingCandidate from a byte array, created by FundingCandidate_write
pub extern "C" fn FundingCandidate_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_FundingCandidateDecodeErrorZ {
	let res: Result<lightning::chain::chaininterface::FundingCandidate, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::chain::chaininterface::FundingCandidate { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
#[no_mangle]
/// Serialize the ChannelFunding object into a byte array which can be read by ChannelFunding_read
pub extern "C" fn ChannelFunding_write(obj: &crate::lightning::chain::chaininterface::ChannelFunding) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*obj }.get_native_ref())
}
#[allow(unused)]
pub(crate) extern "C" fn ChannelFunding_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(unsafe { &*(obj as *const crate::lightning::chain::chaininterface::nativeChannelFunding) })
}
#[no_mangle]
/// Read a ChannelFunding from a byte array, created by ChannelFunding_write
pub extern "C" fn ChannelFunding_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_ChannelFundingDecodeErrorZ {
	let res: Result<lightning::chain::chaininterface::ChannelFunding, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::chain::chaininterface::ChannelFunding { inner: ObjOps::heap_alloc(o), is_owned: true } }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
#[no_mangle]
/// Serialize the FundingPurpose object into a byte array which can be read by FundingPurpose_read
pub extern "C" fn FundingPurpose_write(obj: &crate::lightning::chain::chaininterface::FundingPurpose) -> crate::c_types::derived::CVec_u8Z {
	crate::c_types::serialize_obj(&unsafe { &*obj }.to_native())
}
#[allow(unused)]
pub(crate) extern "C" fn FundingPurpose_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {
	FundingPurpose_write(unsafe { &*(obj as *const FundingPurpose) })
}
#[no_mangle]
/// Read a FundingPurpose from a byte array, created by FundingPurpose_write
pub extern "C" fn FundingPurpose_read(ser: crate::c_types::u8slice) -> crate::c_types::derived::CResult_FundingPurposeDecodeErrorZ {
	let res: Result<lightning::chain::chaininterface::FundingPurpose, lightning::ln::msgs::DecodeError> = crate::c_types::deserialize_obj(ser);
	let mut local_res = match res { Ok(mut o) => crate::c_types::CResultTempl::ok( { crate::lightning::chain::chaininterface::FundingPurpose::native_into(o) }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { crate::lightning::ln::msgs::DecodeError::native_into(e) }).into() };
	local_res
}
/// An interface to send a transaction to the Bitcoin network.
#[repr(C)]
pub struct BroadcasterInterface {
	/// An opaque pointer which is passed to your function implementations as an argument.
	/// This has no meaning in the LDK, and can be NULL or any other value.
	pub this_arg: *mut c_void,
	/// Sends a list of transactions out to (hopefully) be mined.
	/// This only needs to handle the actual broadcasting of transactions, LDK will automatically
	/// rebroadcast transactions that haven't made it into a block.
	///
	/// In some cases LDK may attempt to broadcast a transaction which double-spends another
	/// and this isn't a bug and can be safely ignored.
	///
	/// If more than one transaction is given, these transactions MUST be a
	/// single child and its parents and be broadcast together as a package
	/// (see the [`submitpackage`](https://bitcoincore.org/en/doc/30.0.0/rpc/rawtransactions/submitpackage)
	/// Bitcoin Core RPC).
	///
	/// Implementations MUST NOT assume any topological order on the transactions.
	///
	/// Bitcoin transaction packages are defined in BIP 331 and here:
	/// <https://github.com/bitcoin/bitcoin/blob/master/doc/policy/packages.md>
	///
	/// Each transaction is paired with a [`TransactionType`] indicating the class of transaction
	/// being broadcast, which may be useful for logging, filtering, or prioritization.
	pub broadcast_transactions: extern "C" fn (this_arg: *const c_void, txs: crate::c_types::derived::CVec_C2Tuple_TransactionTransactionTypeZZ),
	/// Called, if set, after this BroadcasterInterface has been cloned into a duplicate object.
	/// The new BroadcasterInterface is provided, and should be mutated as needed to perform a
	/// deep copy of the object pointed to by this_arg or avoid any double-freeing.
	pub cloned: Option<extern "C" fn (new_BroadcasterInterface: &mut BroadcasterInterface)>,
	/// Frees any resources associated with this object given its this_arg pointer.
	/// Does not need to free the outer struct containing function pointers and may be NULL is no resources need to be freed.
	pub free: Option<extern "C" fn(this_arg: *mut c_void)>,
}
unsafe impl Send for BroadcasterInterface {}
unsafe impl Sync for BroadcasterInterface {}
#[allow(unused)]
pub(crate) fn BroadcasterInterface_clone_fields(orig: &BroadcasterInterface) -> BroadcasterInterface {
	BroadcasterInterface {
		this_arg: orig.this_arg,
		broadcast_transactions: Clone::clone(&orig.broadcast_transactions),
		cloned: Clone::clone(&orig.cloned),
		free: Clone::clone(&orig.free),
	}
}
#[no_mangle]
/// Creates a copy of a BroadcasterInterface
pub extern "C" fn BroadcasterInterface_clone(orig: &BroadcasterInterface) -> BroadcasterInterface {
	let mut res = BroadcasterInterface_clone_fields(orig);
	if let Some(f) = orig.cloned { (f)(&mut res) };
	res
}
impl Clone for BroadcasterInterface {
	fn clone(&self) -> Self {
		BroadcasterInterface_clone(self)
	}
}
impl Clone for BroadcasterInterfaceRef {
	fn clone(&self) -> Self {
		Self(BroadcasterInterface_clone(&self.0))
	}
}

use lightning::chain::chaininterface::BroadcasterInterface as rustBroadcasterInterface;
pub struct BroadcasterInterfaceRef(BroadcasterInterface);
impl rustBroadcasterInterface for BroadcasterInterfaceRef {
	fn broadcast_transactions(&self, mut txs: &[(&bitcoin::transaction::Transaction, lightning::chain::chaininterface::TransactionType)]) {
		let mut local_txs = Vec::new(); for item in txs.iter() { local_txs.push( { let (mut orig_txs_0_0, mut orig_txs_0_1) = Clone::clone(item); let mut local_txs_0 = (crate::c_types::Transaction::from_bitcoin(&orig_txs_0_0), crate::lightning::chain::chaininterface::TransactionType::native_into(orig_txs_0_1)).into(); local_txs_0 }); };
		(self.0.broadcast_transactions)(self.0.this_arg, local_txs.into())
	}
}

// We're essentially a pointer already, or at least a set of pointers, so allow us to be used
// directly as a Deref trait in higher-level structs:
impl core::ops::Deref for BroadcasterInterface {
	type Target = BroadcasterInterfaceRef;
	fn deref(&self) -> &Self::Target {
		unsafe { &*(self as *const _ as *const BroadcasterInterfaceRef) }
	}
}
impl core::ops::DerefMut for BroadcasterInterface {
	fn deref_mut(&mut self) -> &mut BroadcasterInterfaceRef {
		unsafe { &mut *(self as *mut _ as *mut BroadcasterInterfaceRef) }
	}
}
/// Calls the free function if one is set
#[no_mangle]
pub extern "C" fn BroadcasterInterface_free(this_ptr: BroadcasterInterface) { }
impl Drop for BroadcasterInterface {
	fn drop(&mut self) {
		if let Some(f) = self.free {
			f(self.this_arg);
		}
	}
}
/// An enum that represents the priority at which we want a transaction to confirm used for feerate
/// estimation.
#[derive(Clone)]
#[must_use]
#[repr(C)]
pub enum ConfirmationTarget {
	/// The most aggressive feerate estimate which we think is reasonable.
	///
	/// This is used to sanity-check our counterparty's feerates and should be as conservative as
	/// possible to ensure that we don't confuse a peer using a very conservative estimator for one
	/// trying to burn channel balance to dust. To ensure that this is never lower than an honest
	/// counterparty's feerate estimate you may wish to use a value which is higher than your
	/// maximum feerate estimate, for example by adding a constant few-hundred or few-thousand
	/// sats-per-kW.
	MaximumFeeEstimate,
	/// We have some funds available on chain which we need to spend prior to some expiry time at
	/// which point our counterparty may be able to steal them.
	///
	/// Generally we have in the high tens to low hundreds of blocks to get our transaction
	/// on-chain (it doesn't have to happen in the next few blocks!), but we shouldn't risk too low
	/// a fee - this should be a relatively high priority feerate.
	UrgentOnChainSweep,
	/// This is the lowest feerate we will allow our channel counterparty to have in an anchor
	/// channel in order to close the channel if a channel party goes away.
	///
	/// This needs to be sufficient to get into the mempool when the channel needs to
	/// be force-closed. Setting too high may result in force-closures if our counterparty attempts
	/// to use a lower feerate. Because this is for anchor channels, we can always bump the feerate
	/// later; the feerate here only needs to be sufficient to enter the mempool.
	///
	/// A good estimate is the expected mempool minimum at the time of force-closure. Obviously this
	/// is not an estimate which is very easy to calculate because we do not know the future. Using
	/// a simple long-term fee estimate or tracking of the mempool minimum is a good approach to
	/// ensure you can always close the channel. A future change to Bitcoin's P2P network
	/// (package relay) may obviate the need for this entirely.
	MinAllowedAnchorChannelRemoteFee,
	/// The lowest feerate we will allow our channel counterparty to have in a non-anchor channel.
	///
	/// This is the feerate on the transaction which we (or our counterparty) will broadcast in
	/// order to close the channel if a channel party goes away. Setting this value too high will
	/// cause immediate force-closures in order to avoid having an unbroadcastable state.
	///
	/// This feerate represents the fee we pick now, which must be sufficient to enter a block at an
	/// arbitrary time in the future. Obviously this is not an estimate which is very easy to
	/// calculate. This can leave channels subject to being unable to close if feerates rise, and in
	/// general you should prefer anchor channels to ensure you can increase the feerate when the
	/// transactions need broadcasting.
	///
	/// Do note some fee estimators round up to the next full sat/vbyte (ie 250 sats per kw),
	/// causing occasional issues with feerate disagreements between an initiator that wants a
	/// feerate of 1.1 sat/vbyte and a receiver that wants 1.1 rounded up to 2. If your fee
	/// estimator rounds subtracting 250 to your desired feerate here can help avoid this issue.
	///
	/// [`ChannelConfig::max_dust_htlc_exposure`]: crate::util::config::ChannelConfig::max_dust_htlc_exposure
	MinAllowedNonAnchorChannelRemoteFee,
	/// This is the feerate on the transaction which we (or our counterparty) will broadcast in
	/// order to close the channel if a channel party goes away.
	///
	/// This needs to be sufficient to get into the mempool when the channel needs to
	/// be force-closed. Setting too low may result in force-closures. Because this is for anchor
	/// channels, it can be a low value as we can always bump the feerate later.
	///
	/// A good estimate is the expected mempool minimum at the time of force-closure. Obviously this
	/// is not an estimate which is very easy to calculate because we do not know the future. Using
	/// a simple long-term fee estimate or tracking of the mempool minimum is a good approach to
	/// ensure you can always close the channel. A future change to Bitcoin's P2P network
	/// (package relay) may obviate the need for this entirely.
	AnchorChannelFee,
	/// Lightning is built around the ability to broadcast a transaction in the future to close our
	/// channel and claim all pending funds. In order to do so, non-anchor channels are built with
	/// transactions which we need to be able to broadcast at some point in the future.
	///
	/// This feerate represents the fee we pick now, which must be sufficient to enter a block at an
	/// arbitrary time in the future. Obviously this is not an estimate which is very easy to
	/// calculate, so most lightning nodes use some relatively high-priority feerate using the
	/// current mempool. This leaves channels subject to being unable to close if feerates rise, and
	/// in general you should prefer anchor channels to ensure you can increase the feerate when the
	/// transactions need broadcasting.
	///
	/// Since this should represent the feerate of a channel close that does not need fee
	/// bumping, this is also used as an upper bound for our attempted feerate when doing cooperative
	/// closure of any channel.
	NonAnchorChannelFee,
	/// When cooperatively closing a channel, this is the minimum feerate we will accept.
	/// Recommended at least within a day or so worth of blocks.
	///
	/// This will also be used when initiating a cooperative close of a channel. When closing a
	/// channel you can override this fee by using
	/// [`ChannelManager::close_channel_with_feerate_and_script`].
	///
	/// [`ChannelManager::close_channel_with_feerate_and_script`]: crate::ln::channelmanager::ChannelManager::close_channel_with_feerate_and_script
	ChannelCloseMinimum,
	/// The feerate used to claim on-chain funds when there is no particular urgency to do so.
	///
	/// It is used to get commitment transactions without any HTLCs confirmed in [`ChannelMonitor`]
	/// and by  [`OutputSweeper`] on transactions spending [`SpendableOutputDescriptor`]s after a
	/// channel closure.
	///
	/// Generally spending these outputs is safe as long as they eventually confirm, so a value
	/// (slightly above) the mempool minimum should suffice. However, as this value will influence
	/// how long funds will be unavailable after channel closure, [`FeeEstimator`] implementors
	/// might want to choose a higher feerate to regain control over funds faster.
	///
	/// [`ChannelMonitor`]: crate::chain::channelmonitor::ChannelMonitor
	/// [`OutputSweeper`]: crate::util::sweep::OutputSweeper
	/// [`SpendableOutputDescriptor`]: crate::sign::SpendableOutputDescriptor
	OutputSpendingFee,
}
use lightning::chain::chaininterface::ConfirmationTarget as ConfirmationTargetImport;
pub(crate) type nativeConfirmationTarget = ConfirmationTargetImport;

impl ConfirmationTarget {
	#[allow(unused)]
	pub(crate) fn to_native(&self) -> nativeConfirmationTarget {
		match self {
			ConfirmationTarget::MaximumFeeEstimate => nativeConfirmationTarget::MaximumFeeEstimate,
			ConfirmationTarget::UrgentOnChainSweep => nativeConfirmationTarget::UrgentOnChainSweep,
			ConfirmationTarget::MinAllowedAnchorChannelRemoteFee => nativeConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
			ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => nativeConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
			ConfirmationTarget::AnchorChannelFee => nativeConfirmationTarget::AnchorChannelFee,
			ConfirmationTarget::NonAnchorChannelFee => nativeConfirmationTarget::NonAnchorChannelFee,
			ConfirmationTarget::ChannelCloseMinimum => nativeConfirmationTarget::ChannelCloseMinimum,
			ConfirmationTarget::OutputSpendingFee => nativeConfirmationTarget::OutputSpendingFee,
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> nativeConfirmationTarget {
		match self {
			ConfirmationTarget::MaximumFeeEstimate => nativeConfirmationTarget::MaximumFeeEstimate,
			ConfirmationTarget::UrgentOnChainSweep => nativeConfirmationTarget::UrgentOnChainSweep,
			ConfirmationTarget::MinAllowedAnchorChannelRemoteFee => nativeConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
			ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => nativeConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
			ConfirmationTarget::AnchorChannelFee => nativeConfirmationTarget::AnchorChannelFee,
			ConfirmationTarget::NonAnchorChannelFee => nativeConfirmationTarget::NonAnchorChannelFee,
			ConfirmationTarget::ChannelCloseMinimum => nativeConfirmationTarget::ChannelCloseMinimum,
			ConfirmationTarget::OutputSpendingFee => nativeConfirmationTarget::OutputSpendingFee,
		}
	}
	#[allow(unused)]
	pub(crate) fn from_native(native: &ConfirmationTargetImport) -> Self {
		let native = unsafe { &*(native as *const _ as *const c_void as *const nativeConfirmationTarget) };
		match native {
			nativeConfirmationTarget::MaximumFeeEstimate => ConfirmationTarget::MaximumFeeEstimate,
			nativeConfirmationTarget::UrgentOnChainSweep => ConfirmationTarget::UrgentOnChainSweep,
			nativeConfirmationTarget::MinAllowedAnchorChannelRemoteFee => ConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
			nativeConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
			nativeConfirmationTarget::AnchorChannelFee => ConfirmationTarget::AnchorChannelFee,
			nativeConfirmationTarget::NonAnchorChannelFee => ConfirmationTarget::NonAnchorChannelFee,
			nativeConfirmationTarget::ChannelCloseMinimum => ConfirmationTarget::ChannelCloseMinimum,
			nativeConfirmationTarget::OutputSpendingFee => ConfirmationTarget::OutputSpendingFee,
		}
	}
	#[allow(unused)]
	pub(crate) fn native_into(native: nativeConfirmationTarget) -> Self {
		match native {
			nativeConfirmationTarget::MaximumFeeEstimate => ConfirmationTarget::MaximumFeeEstimate,
			nativeConfirmationTarget::UrgentOnChainSweep => ConfirmationTarget::UrgentOnChainSweep,
			nativeConfirmationTarget::MinAllowedAnchorChannelRemoteFee => ConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
			nativeConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
			nativeConfirmationTarget::AnchorChannelFee => ConfirmationTarget::AnchorChannelFee,
			nativeConfirmationTarget::NonAnchorChannelFee => ConfirmationTarget::NonAnchorChannelFee,
			nativeConfirmationTarget::ChannelCloseMinimum => ConfirmationTarget::ChannelCloseMinimum,
			nativeConfirmationTarget::OutputSpendingFee => ConfirmationTarget::OutputSpendingFee,
		}
	}
}
/// Creates a copy of the ConfirmationTarget
#[no_mangle]
pub extern "C" fn ConfirmationTarget_clone(orig: &ConfirmationTarget) -> ConfirmationTarget {
	orig.clone()
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ConfirmationTarget_clone_void(this_ptr: *const c_void) -> *mut c_void {
	Box::into_raw(Box::new(unsafe { (*(this_ptr as *const ConfirmationTarget)).clone() })) as *mut c_void
}
#[allow(unused)]
/// Used only if an object of this type is returned as a trait impl by a method
pub(crate) extern "C" fn ConfirmationTarget_free_void(this_ptr: *mut c_void) {
	let _ = unsafe { Box::from_raw(this_ptr as *mut ConfirmationTarget) };
}
#[no_mangle]
/// Utility method to constructs a new MaximumFeeEstimate-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_maximum_fee_estimate() -> ConfirmationTarget {
	ConfirmationTarget::MaximumFeeEstimate}
#[no_mangle]
/// Utility method to constructs a new UrgentOnChainSweep-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_urgent_on_chain_sweep() -> ConfirmationTarget {
	ConfirmationTarget::UrgentOnChainSweep}
#[no_mangle]
/// Utility method to constructs a new MinAllowedAnchorChannelRemoteFee-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_min_allowed_anchor_channel_remote_fee() -> ConfirmationTarget {
	ConfirmationTarget::MinAllowedAnchorChannelRemoteFee}
#[no_mangle]
/// Utility method to constructs a new MinAllowedNonAnchorChannelRemoteFee-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_min_allowed_non_anchor_channel_remote_fee() -> ConfirmationTarget {
	ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee}
#[no_mangle]
/// Utility method to constructs a new AnchorChannelFee-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_anchor_channel_fee() -> ConfirmationTarget {
	ConfirmationTarget::AnchorChannelFee}
#[no_mangle]
/// Utility method to constructs a new NonAnchorChannelFee-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_non_anchor_channel_fee() -> ConfirmationTarget {
	ConfirmationTarget::NonAnchorChannelFee}
#[no_mangle]
/// Utility method to constructs a new ChannelCloseMinimum-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_channel_close_minimum() -> ConfirmationTarget {
	ConfirmationTarget::ChannelCloseMinimum}
#[no_mangle]
/// Utility method to constructs a new OutputSpendingFee-variant ConfirmationTarget
pub extern "C" fn ConfirmationTarget_output_spending_fee() -> ConfirmationTarget {
	ConfirmationTarget::OutputSpendingFee}
/// Get a string which allows debug introspection of a ConfirmationTarget object
pub extern "C" fn ConfirmationTarget_debug_str_void(o: *const c_void) -> Str {
	alloc::format!("{:?}", unsafe { o as *const crate::lightning::chain::chaininterface::ConfirmationTarget }).into()}
/// Generates a non-cryptographic 64-bit hash of the ConfirmationTarget.
#[no_mangle]
pub extern "C" fn ConfirmationTarget_hash(o: &ConfirmationTarget) -> u64 {
	// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core
	#[allow(deprecated)]
	let mut hasher = core::hash::SipHasher::new();
	core::hash::Hash::hash(&o.to_native(), &mut hasher);
	core::hash::Hasher::finish(&hasher)
}
/// Checks if two ConfirmationTargets contain equal inner contents.
/// This ignores pointers and is_owned flags and looks at the values in fields.
#[no_mangle]
pub extern "C" fn ConfirmationTarget_eq(a: &ConfirmationTarget, b: &ConfirmationTarget) -> bool {
	if &a.to_native() == &b.to_native() { true } else { false }
}
/// A trait which should be implemented to provide feerate information on a number of time
/// horizons.
///
/// If access to a local mempool is not feasible, feerate estimates should be fetched from a set of
/// third-parties hosting them. Note that this enables them to affect the propagation of your
/// pre-signed transactions at any time and therefore endangers the safety of channels funds. It
/// should be considered carefully as a deployment.
///
/// Note that all of the functions implemented here *must* be reentrant-safe (obviously - they're
/// called from inside the library in response to chain events, P2P events, or timer events).
///
/// LDK may generate a substantial number of fee-estimation calls in some cases. You should
/// pre-calculate and cache the fee estimate results to ensure you don't substantially slow HTLC
/// handling.
#[repr(C)]
pub struct FeeEstimator {
	/// An opaque pointer which is passed to your function implementations as an argument.
	/// This has no meaning in the LDK, and can be NULL or any other value.
	pub this_arg: *mut c_void,
	/// Gets estimated satoshis of fee required per 1000 Weight-Units.
	///
	/// LDK will wrap this method and ensure that the value returned is no smaller than 253
	/// (ie 1 satoshi-per-byte rounded up to ensure later round-downs don't put us below 1 satoshi-per-byte).
	///
	/// The following unit conversions can be used to convert to sats/KW:
	///  * satoshis-per-byte * 250
	///  * satoshis-per-kbyte / 4
	pub get_est_sat_per_1000_weight: extern "C" fn (this_arg: *const c_void, confirmation_target: crate::lightning::chain::chaininterface::ConfirmationTarget) -> u32,
	/// Frees any resources associated with this object given its this_arg pointer.
	/// Does not need to free the outer struct containing function pointers and may be NULL is no resources need to be freed.
	pub free: Option<extern "C" fn(this_arg: *mut c_void)>,
}
unsafe impl Send for FeeEstimator {}
unsafe impl Sync for FeeEstimator {}
#[allow(unused)]
pub(crate) fn FeeEstimator_clone_fields(orig: &FeeEstimator) -> FeeEstimator {
	FeeEstimator {
		this_arg: orig.this_arg,
		get_est_sat_per_1000_weight: Clone::clone(&orig.get_est_sat_per_1000_weight),
		free: Clone::clone(&orig.free),
	}
}

use lightning::chain::chaininterface::FeeEstimator as rustFeeEstimator;
pub struct FeeEstimatorRef(FeeEstimator);
impl rustFeeEstimator for FeeEstimatorRef {
	fn get_est_sat_per_1000_weight(&self, mut confirmation_target: lightning::chain::chaininterface::ConfirmationTarget) -> u32 {
		let mut ret = (self.0.get_est_sat_per_1000_weight)(self.0.this_arg, crate::lightning::chain::chaininterface::ConfirmationTarget::native_into(confirmation_target));
		ret
	}
}

// We're essentially a pointer already, or at least a set of pointers, so allow us to be used
// directly as a Deref trait in higher-level structs:
impl core::ops::Deref for FeeEstimator {
	type Target = FeeEstimatorRef;
	fn deref(&self) -> &Self::Target {
		unsafe { &*(self as *const _ as *const FeeEstimatorRef) }
	}
}
impl core::ops::DerefMut for FeeEstimator {
	fn deref_mut(&mut self) -> &mut FeeEstimatorRef {
		unsafe { &mut *(self as *mut _ as *mut FeeEstimatorRef) }
	}
}
/// Calls the free function if one is set
#[no_mangle]
pub extern "C" fn FeeEstimator_free(this_ptr: FeeEstimator) { }
impl Drop for FeeEstimator {
	fn drop(&mut self) {
		if let Some(f) = self.free {
			f(self.this_arg);
		}
	}
}
/// Minimum relay fee as required by bitcoin network mempool policy.

#[no_mangle]
pub static INCREMENTAL_RELAY_FEE_SAT_PER_1000_WEIGHT: u64 = lightning::chain::chaininterface::INCREMENTAL_RELAY_FEE_SAT_PER_1000_WEIGHT;
/// Minimum feerate that takes a sane approach to bitcoind weight-to-vbytes rounding.
/// See the following Core Lightning commit for an explanation:
/// <https://github.com/ElementsProject/lightning/commit/2e687b9b352c9092b5e8bd4a688916ac50b44af0>

#[no_mangle]
pub static FEERATE_FLOOR_SATS_PER_KW: u32 = lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
