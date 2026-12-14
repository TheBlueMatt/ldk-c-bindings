// This file is Copyright its original authors, visible in version control
// history and in the source files from which this was generated.
//
// This file is licensed under the license available in the LICENSE or LICENSE.md
// file in the root of this repository or, if no such file exists, the same
// license as that which applies to the original source files from which this
// source was automatically generated.

//! Data structures and encoding for `invoice_error` messages.

/// An error in response to an [`InvoiceRequest`] or an [`Bolt12Invoice`].
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
#[derive(uniffi::Object)]
#[uniffi::export(Debug, Display)]
pub struct InvoiceError {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::invoice_error::InvoiceError>,
}
impl core::fmt::Debug for InvoiceError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
impl core::fmt::Display for InvoiceError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Display::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl InvoiceError {
	/// Constructs a new InvoiceError given each field
	#[uniffi::constructor]
	pub fn new(erroneous_field_arg: Option<std::sync::Arc<crate::lightning::offers::invoice_error::ErroneousField>>, message_arg: std::sync::Arc<crate::lightning_types::string::UntrustedString>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::invoice_error::InvoiceError {
			erroneous_field: erroneous_field_arg.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) }),
			message: { let inner_lock = message_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) },
		}) }
	}
	/// Constructs a InvoiceError from a Bolt12SemanticError
	#[uniffi::constructor]
	pub fn from_bolt12_semantic_error(value: crate::lightning::offers::parse::Bolt12SemanticError) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::invoice_error::InvoiceError::from(value.into_native())) }
	}
	/// Constructs a InvoiceError from a SignError
	#[uniffi::constructor]
	pub fn from_sign_error(value: crate::lightning::offers::merkle::SignError) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::invoice_error::InvoiceError::from(value.into_native())) }
	}
	/// Serialize the InvoiceError object into a byte array which can be read by InvoiceError::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&*self.inner.read().unwrap())
	}
	/// Read a InvoiceError from a byte array, created by InvoiceError::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::lightning::ln::msgs::DecodeError> {
		match <lightning::offers::invoice_error::InvoiceError as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(Self { inner: std::sync::RwLock::new(res) }),
			Err(e) => Err(crate::lightning::ln::msgs::DecodeError::from_native(&e)),
		}
	}
	/// The field in the [`InvoiceRequest`] or the [`Bolt12Invoice`] that contained an error.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	///
	/// The returned value is a copy: changing it does not change this InvoiceError. To change this
	/// InvoiceError, pass the changed value to `set_erroneous_field`.
	pub fn get_erroneous_field(&self) -> Option<std::sync::Arc<crate::lightning::offers::invoice_error::ErroneousField>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).erroneous_field;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::offers::invoice_error::ErroneousField { inner: std::sync::RwLock::new(Clone::clone(inner_val)) }))
	}
	/// The field in the [`InvoiceRequest`] or the [`Bolt12Invoice`] that contained an error.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this InvoiceError.
	pub fn set_erroneous_field(&self, val: Option<std::sync::Arc<crate::lightning::offers::invoice_error::ErroneousField>>) {
		self.inner.write().unwrap().erroneous_field = val.map(|inner_arg| { let inner_lock = inner_arg.inner.read().unwrap(); Clone::clone(&*inner_lock) });
	}
	/// An explanation of the error.
	///
	/// The returned value is a copy: changing it does not change this InvoiceError. To change this
	/// InvoiceError, pass the changed value to `set_message`.
	pub fn get_message(&self) -> std::sync::Arc<crate::lightning_types::string::UntrustedString> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).message;
		std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: std::sync::RwLock::new(Clone::clone(inner_val)) })
	}
	/// An explanation of the error.
	///
	/// This stores a copy of `val`: later changes to the value passed do not change this InvoiceError.
	pub fn set_message(&self, val: std::sync::Arc<crate::lightning_types::string::UntrustedString>) {
		self.inner.write().unwrap().message = { let inner_lock = val.inner.read().unwrap(); Clone::clone(&*inner_lock) };
	}
	/// Creates a copy of this InvoiceError: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
	/// Creates an [`InvoiceError`] with the given message.
	#[uniffi::constructor]
	pub fn from_string(s: String) -> Self {
		let mut ret = <lightning::offers::invoice_error::InvoiceError>::from_string(s);
		Self { inner: std::sync::RwLock::new(ret) }
	}
}

/// The field in the [`InvoiceRequest`] or the [`Bolt12Invoice`] that contained an error.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
#[derive(uniffi::Object)]
#[uniffi::export(Debug)]
pub struct ErroneousField {
	/// The underlying native Rust object
	pub(crate) inner: std::sync::RwLock<lightning::offers::invoice_error::ErroneousField>,
}
impl core::fmt::Debug for ErroneousField {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		core::fmt::Debug::fmt(&*self.inner.read().unwrap(), f)
	}
}
#[uniffi::export]
impl ErroneousField {
	/// Constructs a new ErroneousField given each field
	#[uniffi::constructor]
	pub fn new(tlv_fieldnum_arg: u64, suggested_value_arg: Option<Vec<u8>>) -> Self {
		Self { inner: std::sync::RwLock::new(lightning::offers::invoice_error::ErroneousField {
			tlv_fieldnum: tlv_fieldnum_arg,
			suggested_value: suggested_value_arg.map(|inner_arg| inner_arg),
		}) }
	}
	/// The type number of the TLV field containing the error.
	pub fn get_tlv_fieldnum(&self) -> u64 {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).tlv_fieldnum;
		*inner_val
	}
	/// The type number of the TLV field containing the error.
	pub fn set_tlv_fieldnum(&self, val: u64) {
		self.inner.write().unwrap().tlv_fieldnum = val;
	}
	/// A value to use for the TLV field to avoid the error.
	pub fn get_suggested_value(&self) -> Option<Vec<u8>> {
		let inner_lock = self.inner.read().unwrap();
		let inner_val = &(&*inner_lock).suggested_value;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
	/// A value to use for the TLV field to avoid the error.
	pub fn set_suggested_value(&self, val: Option<Vec<u8>>) {
		self.inner.write().unwrap().suggested_value = val.map(|inner_arg| inner_arg);
	}
	/// Creates a copy of this ErroneousField: a new, independent object holding a clone of the native
	/// value. Later changes to either object do not affect the other.
	pub fn clone(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
		let native_copy = Clone::clone(&*self.inner.read().unwrap());
		std::sync::Arc::new(Self { inner: std::sync::RwLock::new(native_copy) })
	}
}
