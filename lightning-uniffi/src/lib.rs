// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Multi-language bindings to the LDK, exported via uniffi.
#![allow(unknown_lints)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(unused_imports)]
#![allow(unused_variables)]
#![allow(unused_mut)]
#![allow(unused_parens)]
#![allow(unused_unsafe)]
#![allow(unused_braces)]
#![allow(dead_code)]

uniffi::setup_scaffolding!("ldk");

/// A general error which occurred when interacting with the LDK API.
#[derive(Clone, Debug, uniffi::Error)]
pub enum LdkError {
	/// A failure to deserialize an object from its byte-encoded form.
	Decode {
		/// A human-readable description of the error.
		msg: String,
	},
	/// Some other error interacting with the LDK API. The Debug form of the underlying
	/// error is provided for programmatic handling, though matching on it is not
	/// generally recommended as its stability is not guaranteed.
	Other {
		/// The Debug-formatted underlying error.
		msg: String,
	},
}
impl core::fmt::Display for LdkError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		match self {
			LdkError::Decode { msg } => write!(f, "failed to decode object: {}", msg),
			LdkError::Other { msg } => write!(f, "{}", msg),
		}
	}
}
impl std::error::Error for LdkError {}

pub mod version;
pub mod custom_types;
pub mod tuples;
pub mod lightning;
pub mod lightning_types;
pub mod lightning_persister;
pub mod lightning_background_processor;
pub mod lightning_invoice;
pub mod lightning_rapid_gossip_sync;
