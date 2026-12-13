// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! LSPS5 Webhook Registration Protocol Implementation
//!
//! Implements bLIP-55: LSP Protocol for Notification Webhook Registration
//!
//! This module provides functionality for Lightning Service Providers to send
//! webhook notifications to their clients, and for clients to register webhooks
//! with LSPs.
pub mod client;
pub mod event;
pub mod msgs;
pub mod service;
pub mod url_utils;
pub mod validator;
