// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for LSPS5 service.
pub mod time;

/// Converts a human-readable string representation of a short channel ID (SCID)
#[uniffi::export]
pub fn scid_from_human_readable_string(human_readable_scid: String) -> Result<u64, crate::UnitError> {
	let mut ret = lightning_liquidity::utils::scid_from_human_readable_string(&human_readable_scid);
	match ret {
		Ok(res) => Ok(res),
		Err(()) => Err(crate::UnitError::Unit),
	}
}

/// Converts a byte slice to a hexadecimal string representation.
#[uniffi::export]
pub fn hex_str(value: Vec<u8>) -> String {
	let mut ret = lightning_liquidity::utils::hex_str(&value);
	ret
}
