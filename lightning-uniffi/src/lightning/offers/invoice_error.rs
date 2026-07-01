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
pub struct InvoiceError {
	/// The underlying native Rust object
	pub(crate) inner: lightning::offers::invoice_error::InvoiceError,
}
#[uniffi::export]
impl InvoiceError {
	/// Constructs a new InvoiceError given each field
	#[uniffi::constructor]
	pub fn new(erroneous_field_arg: Option<std::sync::Arc<crate::lightning::offers::invoice_error::ErroneousField>>, message_arg: std::sync::Arc<crate::lightning_types::string::UntrustedString>) -> Self {
		Self { inner: lightning::offers::invoice_error::InvoiceError {
			erroneous_field: erroneous_field_arg.map(|inner_arg| Clone::clone(&inner_arg.inner)),
			message: Clone::clone(&message_arg.inner),
		} }
	}
	/// Serialize the InvoiceError object into a byte array which can be read by InvoiceError::read
	pub fn write(&self) -> Vec<u8> {
		lightning::util::ser::Writeable::encode(&self.inner)
	}
	/// Read a InvoiceError from a byte array, created by InvoiceError::write
	#[uniffi::constructor]
	pub fn read(ser: Vec<u8>) -> Result<Self, crate::LdkError> {
		match <lightning::offers::invoice_error::InvoiceError as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &ser[..]) {
			Ok(res) => Ok(InvoiceError { inner: res }),
			Err(e) => Err(crate::LdkError::Decode { msg: format!("{:?}", e) }),
		}
	}
	/// The field in the [`InvoiceRequest`] or the [`Bolt12Invoice`] that contained an error.
	///
	/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
	/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
	pub fn get_erroneous_field(&self) -> Option<std::sync::Arc<crate::lightning::offers::invoice_error::ErroneousField>> {
		let inner_val = &self.inner.erroneous_field;
		inner_val.as_ref().map(|inner_val| std::sync::Arc::new(crate::lightning::offers::invoice_error::ErroneousField { inner: Clone::clone(inner_val) }))
	}
	/// An explanation of the error.
	pub fn get_message(&self) -> std::sync::Arc<crate::lightning_types::string::UntrustedString> {
		let inner_val = &self.inner.message;
		std::sync::Arc::new(crate::lightning_types::string::UntrustedString { inner: Clone::clone(inner_val) })
	}
	/// Creates an [`InvoiceError`] with the given message.
	#[uniffi::constructor]
	pub fn from_string(s: String) -> Self {
		let mut ret = <lightning::offers::invoice_error::InvoiceError>::from_string(s);
		Self { inner: ret }
	}
}

/// The field in the [`InvoiceRequest`] or the [`Bolt12Invoice`] that contained an error.
///
/// [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest
/// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
#[derive(uniffi::Object)]
pub struct ErroneousField {
	/// The underlying native Rust object
	pub(crate) inner: lightning::offers::invoice_error::ErroneousField,
}
#[uniffi::export]
impl ErroneousField {
	/// Constructs a new ErroneousField given each field
	#[uniffi::constructor]
	pub fn new(tlv_fieldnum_arg: u64, suggested_value_arg: Option<Vec<u8>>) -> Self {
		Self { inner: lightning::offers::invoice_error::ErroneousField {
			tlv_fieldnum: tlv_fieldnum_arg,
			suggested_value: suggested_value_arg.map(|inner_arg| inner_arg),
		} }
	}
	/// The type number of the TLV field containing the error.
	pub fn get_tlv_fieldnum(&self) -> u64 {
		let inner_val = &self.inner.tlv_fieldnum;
		*inner_val
	}
	/// A value to use for the TLV field to avoid the error.
	pub fn get_suggested_value(&self) -> Option<Vec<u8>> {
		let inner_val = &self.inner.suggested_value;
		inner_val.as_ref().map(|inner_val| inner_val.clone())
	}
}
