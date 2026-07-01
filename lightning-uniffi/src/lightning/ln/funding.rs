// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Types pertaining to funding channels.

/// The components of a splice's funding transaction that are contributed by one party.
#[derive(uniffi::Object)]
pub struct SpliceContribution {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::funding::SpliceContribution,
}

/// An input to contribute to a channel's funding transaction either when using the v2 channel
/// establishment protocol or when splicing.
#[derive(uniffi::Object)]
pub struct FundingTxInput {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::funding::FundingTxInput,
}
#[uniffi::export]
impl FundingTxInput {
	/// Serialize the FundingTxInput object into a byte array which can be read by FundingTxInput::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a FundingTxInput from a byte array, created by FundingTxInput::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::funding::FundingTxInput as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(FundingTxInput { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}
