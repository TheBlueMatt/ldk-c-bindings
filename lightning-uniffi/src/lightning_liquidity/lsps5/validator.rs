// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! LSPS5 Validator

/// A utility for validating webhook notifications from an LSP.
///
/// In a typical setup, a proxy server receives webhook notifications from the LSP
/// and then forwards them to the client (e.g., via mobile push notifications).
/// This validator should be used by the proxy to verify the authenticity and
/// integrity of the notification before processing or forwarding it.
///
/// # Core Capabilities
///
///  - `validate(...)` -> Verifies signature, and protects against replay attacks.
///
/// The validator stores a [`small number`] of the most recently seen signatures
/// to protect against replays of the same notification.
///
/// [`small number`]: MAX_RECENT_SIGNATURES
/// [`bLIP-55 / LSPS5 specification`]: https://github.com/lightning/blips/pull/55/files
#[derive(uniffi::Object)]
pub struct LSPS5Validator {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning_liquidity::lsps5::validator::LSPS5Validator>,
}
#[uniffi::export]
impl LSPS5Validator {
	/// Create a new LSPS5Validator instance.
	#[uniffi::constructor]
	pub fn new() -> Self {
		let mut ret = <lightning_liquidity::lsps5::validator::LSPS5Validator>::new();
		Self { inner: std::sync::RwLock::new(ret) }
	}
	/// Parse and validate a webhook notification received from an LSP.
	///
	/// Verifies the webhook delivery by verifying the zbase32 LN-style signature against the LSP's node ID and ensuring that the signature is not a replay of a previously seen notification (within the last [`MAX_RECENT_SIGNATURES`] notifications).
	///
	/// Call this method on your proxy/server before processing any webhook notification
	/// to ensure its authenticity.
	///
	/// # Parameters
	/// - `counterparty_node_id`: The LSP's public key, used to verify the signature.
	/// - `timestamp`: ISO8601 time when the LSP created the notification.
	/// - `signature`: The zbase32-encoded LN signature over timestamp+body.
	/// - `notification`: The [`WebhookNotification`] received from the LSP.
	///
	/// Returns the validated [`WebhookNotification`] or an error for signature verification failure or replay attack.
	///
	/// [`WebhookNotification`]: super::msgs::WebhookNotification
	/// [`MAX_RECENT_SIGNATURES`]: MAX_RECENT_SIGNATURES
	pub fn validate(&self, counterparty_node_id: bitcoin::secp256k1::PublicKey, timestamp: std::sync::Arc<crate::lightning_liquidity::lsps0::ser::LSPSDateTime>, signature: String, notification: std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::WebhookNotification>) -> Result<std::sync::Arc<crate::lightning_liquidity::lsps5::msgs::WebhookNotification>, crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError> {
		let mut this_lock = self.inner.read().unwrap();
		let mut ret = this_lock.validate(counterparty_node_id, &*timestamp.inner.read().unwrap(), &signature, &*notification.inner.read().unwrap());
		match ret {
			Ok(res) => Ok(std::sync::Arc::new(crate::lightning_liquidity::lsps5::msgs::WebhookNotification { inner: std::sync::RwLock::new(res) })),
			Err(e) => Err(crate::lightning_liquidity::lsps5::msgs::LSPS5ClientError::from_native(&e)),
		}
	}
}

/// Maximum number of recent signatures to track for replay attack prevention.
///
/// (The native constant `lightning_liquidity::lsps5::validator::MAX_RECENT_SIGNATURES`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn max_recent_signatures() -> u64 {
	let mut ret = lightning_liquidity::lsps5::validator::MAX_RECENT_SIGNATURES;
	ret as u64
}
