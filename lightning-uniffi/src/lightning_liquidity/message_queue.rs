// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Holds types and traits used to implement message queues for [`LSPSMessage`]s.

/// The default [`MessageQueue`] Implementation used by [`LiquidityManager`].
///
/// [`LiquidityManager`]: crate::LiquidityManager
#[derive(uniffi::Object)]
pub struct MessageQueue {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::message_queue::MessageQueue>,
}
