// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Message handling for BOLT 12 Offers.

/// Possible BOLT 12 Offers messages sent and received via an [`OnionMessage`].
///
/// [`OnionMessage`]: crate::ln::msgs::OnionMessage
#[derive(uniffi::Object)]
pub struct OffersMessage {
	/// The underlying native Rust object
	pub(crate) inner: lightning::onion_message::offers::OffersMessage,
}
#[uniffi::export]
impl OffersMessage {
	/// Serialize the OffersMessage object into a byte array which can be read by OffersMessage::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
}
