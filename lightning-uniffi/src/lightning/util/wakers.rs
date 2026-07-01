// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities which allow users to block on some future notification from LDK. These are
//! specifically used by [`ChannelManager`] to allow waiting until the [`ChannelManager`] needs to
//! be re-persisted.
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager

/// Used to signal to one of many waiters that the condition they're waiting on has happened.
///
/// This is usually used by LDK objects such as [`ChannelManager`] or [`PeerManager`] to signal to
/// the background processor that it should wake up and process pending events.
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
/// [`PeerManager`]: crate::ln::peer_handler::PeerManager
#[derive(uniffi::Object)]
pub struct Notifier {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::wakers::Notifier,
}

/// A simple future which can complete once, and calls some callback(s) when it does so.
#[derive(uniffi::Object)]
pub struct Future {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::wakers::Future,
}

/// A struct which can be used to select across many [`Future`]s at once without relying on a full
/// async context.
#[derive(uniffi::Object)]
pub struct Sleeper {
	/// The underlying native Rust object
	pub(crate) inner: lightning::util::wakers::Sleeper,
}
