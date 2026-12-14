// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Contains the main bLIP-50 / LSPS0 client-side object, [`LSPS0ClientHandler`].
//!
//! Please refer to the [bLIP-50 / LSPS0
//! specifcation](https://github.com/lightning/blips/blob/master/blip-0050.md) for more
//! information.

/// A message handler capable of sending and handling bLIP-50 / LSPS0 messages.
///
/// This is a view of the LiquidityManagerSync whose method returned it, as that object was at the time:
/// later changes to the LiquidityManagerSync do not show through it. It keeps that value alive until it is
/// freed or its `free` method is called, after which calling it panics.
#[derive(uniffi::Object)]
pub struct LSPS0ClientHandler {
	/// The native guard along with the (shared, never mutated) native object it borrows from,
	/// or None once freed
	pub(crate) inner: std::sync::RwLock<Option<crate::OwnedGuard<LSPS0ClientHandlerLifetime>>>,
}
/// Names the native LSPS0ClientHandler at any lifetime (see [`crate::GuardLifetime`])
pub(crate) struct LSPS0ClientHandlerLifetime;
impl crate::GuardLifetime for LSPS0ClientHandlerLifetime {
	type Guard<'a> = &'a lightning_liquidity::lsps0::client::LSPS0ClientHandler<crate::lightning::sign::AnyEntropySource, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::AnyKVStoreSync>>;
	// (Only compiles for guards which are covariant in their lifetime)
	fn shorten<'s, 'a>(guard: &'s &'static lightning_liquidity::lsps0::client::LSPS0ClientHandler<crate::lightning::sign::AnyEntropySource, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::AnyKVStoreSync>>) -> &'s &'a lightning_liquidity::lsps0::client::LSPS0ClientHandler<crate::lightning::sign::AnyEntropySource, lightning::util::persist::KVStoreSyncWrapper<crate::lightning::util::persist::AnyKVStoreSync>> { guard }
}
#[uniffi::export]
impl LSPS0ClientHandler {
	/// Calls bLIP-50 / LSPS0's `list_protocols`.
	///
	/// Please refer to the [bLIP-50 / LSPS0
	/// specifcation](https://github.com/lightning/blips/blob/master/blip-0050.md#lsps-specification-support-query)
	/// for more information.
	pub fn list_protocols(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey) {
		let this_guard_lock = self.inner.read().unwrap();
		let this_guard = this_guard_lock.as_ref().expect("LSPS0ClientHandler was freed and can no longer be used").get();
		let mut ret = this_guard.list_protocols(&counterparty_node_id);
		ret
	}
	/// Releases the native LSPS0ClientHandler and this view's share of the LiquidityManagerSync it borrows from,
	/// without waiting for this object to be freed. Calling anything else on this object
	/// afterwards panics.
	pub fn free(&self) {
		let freed = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
		drop(freed);
	}
}
