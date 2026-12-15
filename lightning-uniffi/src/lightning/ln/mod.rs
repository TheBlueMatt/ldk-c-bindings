// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Implementations of various parts of the Lightning protocol are in this module.
pub mod chan_utils;
pub mod channel_keys;
pub mod channel_state;
pub mod channelmanager;
pub mod funding;
pub mod inbound_payment;
pub mod msgs;
pub mod onion_payment;
pub mod our_peer_storage;
pub mod peer_handler;
pub mod script;
pub mod types;
pub mod invoice_utils;
pub mod onion_utils;
pub mod outbound_payment;
pub mod wire;

/// Maximum Lightning message data length according to
/// [BOLT-8](https://github.com/lightning/bolts/blob/v1.0/08-transport.md#lightning-message-specification)
/// and [BOLT-1](https://github.com/lightning/bolts/blob/master/01-messaging.md#lightning-message-format):
///
/// (The native constant `lightning::ln::LN_MAX_MSG_LEN`, exported as a function returning its
/// value.)
#[uniffi::export]
pub fn ln_max_msg_len() -> u64 {
	let mut ret = lightning::ln::LN_MAX_MSG_LEN;
	ret as u64
}
