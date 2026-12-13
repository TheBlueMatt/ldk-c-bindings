// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Utilities for LSPS5 service.

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

pub mod time;
mod async_poll {

use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature="no-std")]
use alloc::{vec::Vec, boxed::Box};

}
/// Converts a human-readable string representation of a short channel ID (SCID)
#[no_mangle]
pub extern "C" fn scid_from_human_readable_string(mut human_readable_scid: crate::c_types::Str) -> crate::c_types::derived::CResult_u64NoneZ {
	let mut ret = lightning_liquidity::utils::scid_from_human_readable_string(human_readable_scid.into_str());
	let mut local_ret = match ret { Ok(mut o) => crate::c_types::CResultTempl::ok( { o }).into(), Err(mut e) => crate::c_types::CResultTempl::err( { () /*e*/ }).into() };
	local_ret
}

/// Converts a byte slice to a hexadecimal string representation.
#[no_mangle]
pub extern "C" fn hex_str(mut value: crate::c_types::u8slice) -> crate::c_types::Str {
	let mut ret = lightning_liquidity::utils::hex_str(value.to_slice());
	ret.into()
}

