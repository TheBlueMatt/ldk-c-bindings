// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Low-level onion manipulation logic and fields

/// The reason that a HTLC was failed by the local node. These errors either represent direct,
/// human-readable mappings of BOLT04 error codes or provide additional information that would
/// otherwise be erased by the BOLT04 error code.
///
/// For example:
/// [`Self::FeeInsufficient`] is a direct representation of its underlying BOLT04 error code.
/// [`Self::PrivateChannelForward`] provides additional information that is not provided by its
///  BOLT04 error code.
#[derive(uniffi::Object)]
pub struct LocalHTLCFailureReason {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::onion_utils::LocalHTLCFailureReason,
}
#[uniffi::export]
impl LocalHTLCFailureReason {
	/// Serialize the LocalHTLCFailureReason object into a byte array which can be read by LocalHTLCFailureReason::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a LocalHTLCFailureReason from a byte array, created by LocalHTLCFailureReason::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::onion_utils::LocalHTLCFailureReason as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(LocalHTLCFailureReason { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}

/// Attribution data allows the sender of an HTLC to identify which hop failed an HTLC robustly,
/// preventing earlier hops from corrupting the HTLC failure information (or at least allowing the
/// sender to identify the earliest hop which corrupted HTLC failure information).
///
/// Additionally, it allows a sender to identify how long each hop along a path held an HTLC, with
/// 100ms granularity.
#[derive(uniffi::Object)]
pub struct AttributionData {
	/// The underlying native Rust object
	pub(crate) inner: lightning::ln::onion_utils::AttributionData,
}
#[uniffi::export]
impl AttributionData {
	/// Serialize the AttributionData object into a byte array which can be read by AttributionData::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a AttributionData from a byte array, created by AttributionData::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::ln::onion_utils::AttributionData as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(AttributionData { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
}
