// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Log traits live here, which are called throughout the library to provide useful information for
//! debugging purposes.
//!
//! Log messages should be filtered client-side by implementing check against a given [`Record`]'s
//! [`Level`] field. Each module may have its own Logger or share one.

/// An enum representing the available verbosity levels of the logger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Level {
	/// Designates extremely verbose information, including gossip-induced messages
	Gossip,
	/// Designates very low priority, often extremely verbose, information
	Trace,
	/// Designates lower priority information
	Debug,
	/// Designates useful information
	Info,
	/// Designates hazardous situations
	Warn,
	/// Designates very serious errors
	Error,
}
impl Level {
	#[allow(unused)]
	pub(crate) fn from_native(native: &lightning::util::logger::Level) -> Self {
		match native {
			lightning::util::logger::Level::Gossip => Level::Gossip,
			lightning::util::logger::Level::Trace => Level::Trace,
			lightning::util::logger::Level::Debug => Level::Debug,
			lightning::util::logger::Level::Info => Level::Info,
			lightning::util::logger::Level::Warn => Level::Warn,
			lightning::util::logger::Level::Error => Level::Error,
			#[allow(unreachable_patterns)]
			_ => unreachable!("all variants of Level are mapped"),
		}
	}
	#[allow(unused)]
	pub(crate) fn into_native(&self) -> lightning::util::logger::Level {
		match self {
			Level::Gossip => lightning::util::logger::Level::Gossip,
			Level::Trace => lightning::util::logger::Level::Trace,
			Level::Debug => lightning::util::logger::Level::Debug,
			Level::Info => lightning::util::logger::Level::Info,
			Level::Warn => lightning::util::logger::Level::Warn,
			Level::Error => lightning::util::logger::Level::Error,
		}
	}
}

/// Get the string representation of a Level
#[uniffi::export]
pub fn level_to_str(obj: crate::lightning::util::logger::Level) -> String {
	format!("{}", obj.into_native())
}

/// Returns the most verbose logging level.
#[uniffi::export]
pub fn level_max() -> crate::lightning::util::logger::Level {
	let mut ret = lightning::util::logger::Level::max();
	crate::lightning::util::logger::Level::from_native(&ret)
}

/// A Record, unit of logging output with Metadata to enable filtering
/// Module_path, file, line to inform on log's source
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display)]
pub struct Record {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::util::logger::Record>,
}
impl core::fmt::Debug for Record {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for Record {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl Record {
	/// Constructs a new Record given each field
	#[uniffi::constructor]
	pub fn new(level_arg: crate::lightning::util::logger::Level, peer_id_arg: Option<bitcoin::secp256k1::PublicKey>, channel_id_arg: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>, args_arg: String, module_path_arg: String, file_arg: String, line_arg: u32, payment_hash_arg: Option<lightning_types::payment::PaymentHash>, payment_id_arg: Option<lightning::ln::channelmanager::PaymentId>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::util::logger::Record {
			level: level_arg.into_native(),
			peer_id: peer_id_arg.map(|inner_arg| inner_arg),
			channel_id: channel_id_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			args: args_arg,
			module_path: crate::intern_static_str(module_path_arg),
			file: crate::intern_static_str(file_arg),
			line: line_arg,
			payment_hash: payment_hash_arg.map(|inner_arg| inner_arg),
			payment_id: payment_id_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// The verbosity level of the message.
	pub fn get_level(&self) -> crate::lightning::util::logger::Level {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).level;
		crate::lightning::util::logger::Level::from_native(inner_val)
	}
	/// The verbosity level of the message.
	pub fn set_level(&self, val: crate::lightning::util::logger::Level) {
		self.inner.write().unwrap().level = val.into_native();
	}
	/// The node id of the peer pertaining to the logged record. Since peer_id is not repeated in the message body,
	/// include it in the log output so entries remain clear.
	///
	/// Note that in some cases a [`Self::channel_id`] may be filled in but this may still be
	/// `None`, depending on if the peer information is readily available in LDK when the log is
	/// generated.
	pub fn get_peer_id(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).peer_id;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The node id of the peer pertaining to the logged record. Since peer_id is not repeated in the message body,
	/// include it in the log output so entries remain clear.
	///
	/// Note that in some cases a [`Self::channel_id`] may be filled in but this may still be
	/// `None`, depending on if the peer information is readily available in LDK when the log is
	/// generated.
	pub fn set_peer_id(&self, val: Option<bitcoin::secp256k1::PublicKey>) {
		self.inner.write().unwrap().peer_id = val.map(|inner_arg| inner_arg);
	}
	/// The channel id of the channel pertaining to the logged record. May be a temporary id before
	/// the channel has been funded. Since channel_id is not repeated in the message body,
	/// include it in the log output so entries remain clear.
	///
	/// The returned value is a copy: changing it does not change this Record. To change this
	/// Record, pass the changed value to `set_channel_id`.
	pub fn get_channel_id(&self) -> Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).channel_id;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::ln::types::ChannelId { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The channel id of the channel pertaining to the logged record. May be a temporary id before
	/// the channel has been funded. Since channel_id is not repeated in the message body,
	/// include it in the log output so entries remain clear.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this Record.
	pub fn set_channel_id(&self, val: Option<std::sync::Arc<crate::lightning::ln::types::ChannelId>>) {
		self.inner.write().unwrap().channel_id = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// The message body.
	pub fn get_args(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).args;
		inner_val.clone()
	}
	/// The message body.
	pub fn set_args(&self, val: String) {
		self.inner.write().unwrap().args = val;
	}
	/// The module path of the message.
	pub fn get_module_path(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).module_path;
		(*inner_val).to_owned()
	}
	/// The module path of the message.
	pub fn set_module_path(&self, val: String) {
		self.inner.write().unwrap().module_path = crate::intern_static_str(val);
	}
	/// The source file containing the message.
	pub fn get_file(&self) -> String {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).file;
		(*inner_val).to_owned()
	}
	/// The source file containing the message.
	pub fn set_file(&self, val: String) {
		self.inner.write().unwrap().file = crate::intern_static_str(val);
	}
	/// The line containing the message.
	pub fn get_line(&self) -> u32 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).line;
		*inner_val
	}
	/// The line containing the message.
	pub fn set_line(&self, val: u32) {
		self.inner.write().unwrap().line = val;
	}
	/// The payment hash.
	///
	/// Since payment_hash is generally not repeated in the message body, you should ensure you log
	/// it so that entries remain clear.
	///
	/// Note that payments don't always have a [`PaymentHash`] immediately - when paying BOLT 12
	/// offers the [`PaymentHash`] is only selected a ways into the payment process. Thus, when
	/// searching your logs for specific payments you should also search for the relevant
	/// [`Self::payment_id`].
	pub fn get_payment_hash(&self) -> Option<lightning_types::payment::PaymentHash> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_hash;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The payment hash.
	///
	/// Since payment_hash is generally not repeated in the message body, you should ensure you log
	/// it so that entries remain clear.
	///
	/// Note that payments don't always have a [`PaymentHash`] immediately - when paying BOLT 12
	/// offers the [`PaymentHash`] is only selected a ways into the payment process. Thus, when
	/// searching your logs for specific payments you should also search for the relevant
	/// [`Self::payment_id`].
	pub fn set_payment_hash(&self, val: Option<lightning_types::payment::PaymentHash>) {
		self.inner.write().unwrap().payment_hash = val.map(|inner_arg| inner_arg);
	}
	/// The payment id if the log pertained to a payment with an ID.
	pub fn get_payment_id(&self) -> Option<lightning::ln::channelmanager::PaymentId> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).payment_id;
		inner_val.as_ref().map(|inner_val| Clone::clone(inner_val))
	}
	/// The payment id if the log pertained to a payment with an ID.
	pub fn set_payment_id(&self, val: Option<lightning::ln::channelmanager::PaymentId>) {
		self.inner.write().unwrap().payment_id = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this Record: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}

/// A trait encapsulating the operations required of a logger. Keep in mind that log messages might not be entirely
/// self-explanatory and may need accompanying context fields to be fully understood.
///
/// (This is the interface implementations of Logger written against these bindings implement. An
/// implementation is wrapped in an [`AnyLogger`] to be handed to anything which takes one.)
///
/// Native code keeps an implementation alive for as long as it holds it: the application need not
/// hold on to an implementation it has passed in (wrapped in an [`AnyLogger`]). An implementation
/// must not, in turn, keep alive anything which holds the implementation - directly or through
/// other objects: neither would ever be freed, nor would anything either of them holds. An
/// implementation which needs such an object holds a weak reference (of its language) to the very
/// object the application keeps, or releases its reference at shutdown. See "Object lifetimes and
/// reference cycles" in the documentation of these bindings.
#[uniffi::export(with_foreign)]
pub trait Logger: Send + Sync {
	/// Logs the [`Record`]. Since [`Record::channel_id`], [`Record::peer_id`] and [`Record::payment_hash`] are not
	/// embedded in the message body, log implementations should print those alongside the message to keep entries
	/// clear.
	fn log(&self, record: std::sync::Arc<crate::lightning::util::logger::Record>);
}

/// A holder for a (possibly foreign-language) implementation of Logger, implementing the
/// native rust-lightning trait for it by converting each call's arguments and return value.
#[derive(Clone)]
pub struct LoggerAdapter {
	/// The underlying implementation
	pub inner: std::sync::Arc<dyn Logger>,
}
impl lightning::util::logger::Logger for LoggerAdapter {
	fn log(&self, record: lightning::util::logger::Record) {
		let mut ret = self.inner.log(std::sync::Arc::new(crate::lightning::util::logger::Record { inner: std::sync::RwLock::new(record) }));
		ret
	}
}

/// The implementation of Logger an [`AnyLogger`] holds: a (possibly foreign-language) implementation
/// of the [`Logger`] trait, called through its adapter.
/// This is what native code generic over a Logger is instantiated with (through the [`AnyLogger`]
/// struct); it is not exposed to foreign languages.
#[derive(Clone)]
pub enum LoggerImpl {
	/// A (possibly foreign-language) implementation of [`Logger`]
	Foreign(LoggerAdapter),
}
impl lightning::util::logger::Logger for LoggerImpl {
	#[inline]
	fn log(&self, record: lightning::util::logger::Record) {
		match self {
			LoggerImpl::Foreign(this_impl) => lightning::util::logger::Logger::log(this_impl, record),
		}
	}
}

/// Some implementation of Logger: what is passed (and returned) wherever one is needed.
///
/// An implementation of the [`Logger`] trait (eg one written in a foreign language) is wrapped by the
/// constructor, and is then called through that trait with every argument converted.
///
/// The methods are those of the trait, each forwarded to the implementation held.
///
/// An `AnyLogger` keeps the implementation it holds alive, and so does whatever it is passed to,
/// for as long as that holds it: the application may release the `AnyLogger` itself right after
/// passing it on. An implementation must not store an `AnyLogger` of itself, nor anything else
/// which holds it - directly or through other objects: neither would ever be freed. Make the
/// `AnyLogger` where it is passed instead. An implementation which needs an object it was given to
/// holds a weak reference (of its language) to the very object the application keeps, or releases
/// its reference at shutdown. See "Object lifetimes and reference cycles" in the documentation of
/// these bindings.
#[derive(uniffi::Object, Clone)]
pub struct AnyLogger {
	/// The implementation held
	pub(crate) inner: LoggerImpl,
}
impl core::ops::Deref for AnyLogger {
	type Target = LoggerImpl;
	fn deref(&self) -> &LoggerImpl { &self.inner }
}
#[uniffi::export]
impl AnyLogger {
	/// Wraps an implementation of the [`Logger`] trait (eg one written in a foreign language), which is
	/// then called through that trait, with every argument and return value converted.
	///
	/// The returned `AnyLogger` keeps `implementation` alive, and so does whatever it is passed to, for
	/// as long as that holds it. Do not store it in `implementation` itself, which would then never be
	/// freed: make one wherever it is passed.
	#[uniffi::constructor]
	pub fn new(implementation: std::sync::Arc<dyn Logger>) -> Self {
		Self { inner: LoggerImpl::Foreign(LoggerAdapter { inner: implementation }) }
	}
	/// Logs the [`Record`]. Since [`Record::channel_id`], [`Record::peer_id`] and [`Record::payment_hash`] are not
	/// embedded in the message body, log implementations should print those alongside the message to keep entries
	/// clear.
	pub fn log(&self, record: std::sync::Arc<crate::lightning::util::logger::Record>) {
		let mut ret = lightning::util::logger::Logger::log(&self.inner, { let inner_lock = record.inner.read().unwrap(); Clone::clone(&*inner_lock) });
		ret
	}
}
