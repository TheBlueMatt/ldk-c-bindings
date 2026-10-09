// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Error types live here.

/// Indicates an error on the client's part (usually some variant of attempting to use too-low or
/// too-high values)
#[derive(Clone, uniffi::Error)]
pub enum APIError {
	/// Indicates the API was wholly misused (see err for more). Cases where these can be returned
	/// are documented, but generally indicates some precondition of a function was violated.
	APIMisuseError {
		/// A human-readable error message
		err: String,
	},
	/// Due to a high feerate, we were unable to complete the request.
	/// For example, this may be returned if the feerate implies we cannot open a channel at the
	/// requested value, but opening a larger channel would succeed.
	FeeRateTooHigh {
		/// A human-readable error message
		err: String,
		/// The feerate which was too high.
		feerate: u32,
	},
	/// A malformed Route was provided (eg overflowed value, node id mismatch, overly-looped route,
	/// too-many-hops, etc).
	InvalidRoute {
		/// A human-readable error message
		err: String,
	},
	/// We were unable to complete the request as the Channel required to do so is unable to
	/// complete the request (or was not found). This can take many forms, including disconnected
	/// peer, channel at capacity, channel shutting down, etc.
	ChannelUnavailable {
		/// A human-readable error message
		err: String,
	},
	/// An attempt to call [`chain::Watch::watch_channel`]/[`chain::Watch::update_channel`]
	/// returned a [`ChannelMonitorUpdateStatus::InProgress`] indicating the persistence of a
	/// monitor update is awaiting async resolution. Once it resolves the attempted action should
	/// complete automatically.
	///
	/// [`chain::Watch::watch_channel`]: crate::chain::Watch::watch_channel
	/// [`chain::Watch::update_channel`]: crate::chain::Watch::update_channel
	/// [`ChannelMonitorUpdateStatus::InProgress`]: crate::chain::ChannelMonitorUpdateStatus::InProgress
	MonitorUpdateInProgress,
	/// [`SignerProvider::get_shutdown_scriptpubkey`] returned a shutdown scriptpubkey incompatible
	/// with the channel counterparty as negotiated in [`InitFeatures`].
	///
	/// Using a SegWit v0 script should resolve this issue. If you cannot, you won't be able to open
	/// a channel or cooperatively close one with this peer (and will have to force-close instead).
	///
	/// [`SignerProvider::get_shutdown_scriptpubkey`]: crate::sign::SignerProvider::get_shutdown_scriptpubkey
	/// [`InitFeatures`]: crate::types::features::InitFeatures
	IncompatibleShutdownScript {
		/// The incompatible shutdown script.
		script: std::sync::Arc<crate::lightning::ln::script::ShutdownScript>,
	},
}
impl APIError {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::errors::APIError) -> Self {
		match native {
			lightning::util::errors::APIError::APIMisuseError { err, .. } => APIError::APIMisuseError {
				err: err.clone(),
			},
			lightning::util::errors::APIError::FeeRateTooHigh { err, feerate, .. } => APIError::FeeRateTooHigh {
				err: err.clone(),
				feerate: *feerate,
			},
			lightning::util::errors::APIError::InvalidRoute { err, .. } => APIError::InvalidRoute {
				err: err.clone(),
			},
			lightning::util::errors::APIError::ChannelUnavailable { err, .. } => APIError::ChannelUnavailable {
				err: err.clone(),
			},
			lightning::util::errors::APIError::MonitorUpdateInProgress => APIError::MonitorUpdateInProgress,
			lightning::util::errors::APIError::IncompatibleShutdownScript { script, .. } => APIError::IncompatibleShutdownScript {
				script: std::sync::Arc::new(crate::lightning::ln::script::ShutdownScript { inner: std::sync::RwLock::new(Clone::clone(script)) }),
			},
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of APIError are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(self) -> lightning::util::errors::APIError {
		match self {
			APIError::APIMisuseError { err, } => lightning::util::errors::APIError::APIMisuseError {
				err: err,
			},
			APIError::FeeRateTooHigh { err, feerate, } => lightning::util::errors::APIError::FeeRateTooHigh {
				err: err,
				feerate: feerate,
			},
			APIError::InvalidRoute { err, } => lightning::util::errors::APIError::InvalidRoute {
				err: err,
			},
			APIError::ChannelUnavailable { err, } => lightning::util::errors::APIError::ChannelUnavailable {
				err: err,
			},
			APIError::MonitorUpdateInProgress => lightning::util::errors::APIError::MonitorUpdateInProgress,
			APIError::IncompatibleShutdownScript { script, } => lightning::util::errors::APIError::IncompatibleShutdownScript {
				script: { let inner_lock = script.inner.read().unwrap(); Clone::clone(&*inner_lock) },
			},
		}
	}
}
impl core::fmt::Display for APIError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str(match self {
			APIError::APIMisuseError { .. } => "APIMisuseError",
			APIError::FeeRateTooHigh { .. } => "FeeRateTooHigh",
			APIError::InvalidRoute { .. } => "InvalidRoute",
			APIError::ChannelUnavailable { .. } => "ChannelUnavailable",
			APIError::MonitorUpdateInProgress { .. } => "MonitorUpdateInProgress",
			APIError::IncompatibleShutdownScript { .. } => "IncompatibleShutdownScript",
		})
	}
}
impl core::fmt::Debug for APIError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&Clone::clone(self).into_native(), f)
	}
}
impl std::error::Error for APIError {}

/// Serialize the APIError into a byte array which can be read by api_error_read
#[uniffi::export]
pub fn api_error_write(obj: crate::lightning::util::errors::APIError) -> Vec<u8> {
	lightning::util::ser::Writeable::encode(&obj.into_native())
}

/// Read a APIError from a byte array, created by api_error_write. Returns None if the bytes
/// decode to a value which this version does not understand (but may skip).
#[uniffi::export]
pub fn api_error_read(ser: Vec<u8>) -> Result<Option<crate::lightning::util::errors::APIError>, crate::lightning::ln::msgs::DecodeError> {
	match <lightning::util::errors::APIError as lightning::util::ser::MaybeReadable>::read(&mut &ser[..]) {
		Ok(res) => Ok(res.map(|res| crate::lightning::util::errors::APIError::from_native(&res))),
		Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
	}
}
