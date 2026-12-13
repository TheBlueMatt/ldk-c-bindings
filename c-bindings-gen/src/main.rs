// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Converts a rust crate into a rust crate containing a number of C-exported wrapper functions and
//! classes (which is exportable using cbindgen).
//! In general, supports convering:
//!  * structs as a pointer to the underlying type (either owned or not owned),
//!  * traits as a void-ptr plus a jump table,
//!  * enums as an equivalent enum with all the inner fields mapped to the mapped types,
//!  * certain containers (tuples, slices, Vecs, Options, and Results currently) to a concrete
//!    version of a defined container template.
//!
//! It also generates relevant memory-management functions and free-standing functions with
//! parameters mapped.

use std::collections::{HashMap, hash_map, HashSet};
use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::iter::FromIterator;
use std::process;

use proc_macro2::Span;
use quote::format_ident;
use syn::parse_quote;

mod types;
mod blocks;
mod uniffi_gen;
use types::*;
use blocks::*;

const DEFAULT_IMPORTS: &'static str = "
use alloc::str::FromStr;
use alloc::string::String;
use core::ffi::c_void;
use core::convert::Infallible;
use bitcoin::hashes::Hash;
use crate::c_types::*;
#[cfg(feature=\"no-std\")]
use alloc::{vec::Vec, boxed::Box};
";


/// str.rsplit_once but with an older MSRV
fn rsplit_once<'a>(inp: &'a str, pattern: &str) -> Option<(&'a str, &'a str)> {
	let mut iter = inp.rsplitn(2, pattern);
	let second_entry = iter.next().unwrap();
	Some((iter.next().unwrap(), second_entry))
}

// *************************************
// *** Manually-expanded conversions ***
// *************************************

/// Convert "impl trait_path for for_ty { .. }" for manually-mapped types (ie (de)serialization)
fn maybe_convert_trait_impl<W: std::io::Write>(w: &mut W, trait_path: &syn::Path, for_ty: &syn::Type, types: &mut TypeResolver, generics: &GenericTypes) {
	if let Some(t) = types.maybe_resolve_path(&trait_path, Some(generics)) {
		let for_obj;
		let full_obj_path;
		let native_path;
		let mut has_inner = false;
		if let syn::Type::Path(ref p) = for_ty {
			let resolved_path = types.resolve_path(&p.path, Some(generics));
			for_obj = format!("{}", p.path.segments.last().unwrap().ident);
			full_obj_path = format!("crate::{}", resolved_path);
			has_inner = types.c_type_has_inner_from_path(&resolved_path);
			let (path, name) = full_obj_path.rsplit_once("::").unwrap();
			native_path = path.to_string() + "::native" + name;
		} else {
			// We assume that anything that isn't a Path is somehow a generic that ends up in our
			// derived-types module.
			let mut for_obj_vec = Vec::new();
			types.write_c_type(&mut for_obj_vec, for_ty, Some(generics), false);
			full_obj_path = String::from_utf8(for_obj_vec).unwrap();
			native_path = full_obj_path.clone();
			if !full_obj_path.starts_with(TypeResolver::generated_container_path()) { return; }
			for_obj = full_obj_path[TypeResolver::generated_container_path().len() + 2..].into();
		}

		match &t as &str {
			"lightning::util::ser::Writeable" => {
				writeln!(w, "#[no_mangle]").unwrap();
				writeln!(w, "/// Serialize the {} object into a byte array which can be read by {}_read", for_obj, for_obj).unwrap();
				writeln!(w, "pub extern \"C\" fn {}_write(obj: &{}) -> crate::c_types::derived::CVec_u8Z {{", for_obj, full_obj_path).unwrap();

				let ref_type: syn::Type = syn::parse_quote!(&#for_ty);
				assert!(!types.write_from_c_conversion_new_var(w, &format_ident!("obj"), &ref_type, Some(generics)));

				write!(w, "\tcrate::c_types::serialize_obj(").unwrap();
				types.write_from_c_conversion_prefix(w, &ref_type, Some(generics));
				write!(w, "unsafe {{ &*obj }}").unwrap();
				types.write_from_c_conversion_suffix(w, &ref_type, Some(generics));
				writeln!(w, ")").unwrap();

				writeln!(w, "}}").unwrap();

				writeln!(w, "#[allow(unused)]").unwrap();
				writeln!(w, "pub(crate) extern \"C\" fn {}_write_void(obj: *const c_void) -> crate::c_types::derived::CVec_u8Z {{", for_obj).unwrap();
				if has_inner {
					writeln!(w, "\tcrate::c_types::serialize_obj(unsafe {{ &*(obj as *const {}) }})", native_path).unwrap();
				} else {
					writeln!(w, "\t{}_write(unsafe {{ &*(obj as *const {}) }})", for_obj, for_obj).unwrap();
				}
				writeln!(w, "}}").unwrap();
			},
			"lightning::util::ser::Readable"|"lightning::util::ser::LengthReadable"|"lightning::util::ser::ReadableArgs"|"lightning::util::ser::MaybeReadable" => {
				// Create the Result<Object, DecodeError> syn::Type
				let mut res_ty: syn::Type = parse_quote!(Result<#for_ty, lightning::ln::msgs::DecodeError>);

				writeln!(w, "#[no_mangle]").unwrap();
				writeln!(w, "/// Read a {} from a byte array, created by {}_write", for_obj, for_obj).unwrap();
				write!(w, "pub extern \"C\" fn {}_read(ser: crate::c_types::u8slice", for_obj).unwrap();

				let mut arg_conv = Vec::new();
				if t == "lightning::util::ser::ReadableArgs" {
					assert!(trait_path.leading_colon.is_none());
					let args_seg = trait_path.segments.iter().last().unwrap();
					assert_eq!(format!("{}", args_seg.ident), "ReadableArgs");
					if let syn::PathArguments::AngleBracketed(args) = &args_seg.arguments {
						assert_eq!(args.args.len(), 1);
						if let syn::GenericArgument::Type(args_ty) = args.args.iter().next().unwrap() {
							macro_rules! write_arg_conv {
								($ty: expr, $arg_name: expr) => {
									write!(w, ", {}: ", $arg_name).unwrap();
									types.write_c_type(w, $ty, Some(generics), false);

									write!(&mut arg_conv, "\t").unwrap();
									if types.write_from_c_conversion_new_var(&mut arg_conv, &format_ident!("{}", $arg_name), &$ty, Some(generics)) {
										write!(&mut arg_conv, "\n\t").unwrap();
									}

									write!(&mut arg_conv, "let {}_conv = ", $arg_name).unwrap();
									types.write_from_c_conversion_prefix(&mut arg_conv, &$ty, Some(generics));
									write!(&mut arg_conv, "{}", $arg_name).unwrap();
									types.write_from_c_conversion_suffix(&mut arg_conv, &$ty, Some(generics));
									write!(&mut arg_conv, ";\n").unwrap();
								}
							}

							if let syn::Type::Tuple(tup) = args_ty {
								// Crack open tuples and make them separate arguments instead of
								// converting the full tuple. This makes it substantially easier to
								// reason about things like references in the tuple fields.
								let mut arg_conv_res = Vec::new();
								for (idx, elem) in tup.elems.iter().enumerate() {
									let arg_name = format!("arg_{}", ('a' as u8 + idx as u8) as char);
									write_arg_conv!(elem, arg_name);
									write!(&mut arg_conv_res, "{}_conv{}", arg_name, if idx != tup.elems.len() - 1 { ", " } else { "" }).unwrap();
								}
								writeln!(&mut arg_conv, "\tlet arg_conv = ({});", String::from_utf8(arg_conv_res).unwrap()).unwrap();
							} else {
								write_arg_conv!(args_ty, "arg");
							}
						} else { unreachable!(); }
					} else { unreachable!(); }
				} else if t == "lightning::util::ser::MaybeReadable" {
					res_ty = parse_quote!(Result<Option<#for_ty>, lightning::ln::msgs::DecodeError>);
				}
				write!(w, ") -> ").unwrap();
				types.write_c_type(w, &res_ty, Some(generics), false);
				writeln!(w, " {{").unwrap();

				if t == "lightning::util::ser::ReadableArgs" {
					w.write(&arg_conv).unwrap();
				}

				write!(w, "\tlet res: ").unwrap();
				// At least in one case we need type annotations here, so provide them.
				types.write_rust_type(w, Some(generics), &res_ty, false);

				if t == "lightning::util::ser::ReadableArgs" {
					writeln!(w, " = crate::c_types::deserialize_obj_arg(ser, arg_conv);").unwrap();
				} else if t == "lightning::util::ser::MaybeReadable" {
					writeln!(w, " = crate::c_types::maybe_deserialize_obj(ser);").unwrap();
				} else {
					writeln!(w, " = crate::c_types::deserialize_obj(ser);").unwrap();
				}
				write!(w, "\t").unwrap();
				if types.write_to_c_conversion_new_var(w, &format_ident!("res"), &res_ty, Some(generics), false) {
					write!(w, "\n\t").unwrap();
				}
				types.write_to_c_conversion_inline_prefix(w, &res_ty, Some(generics), false);
				write!(w, "res").unwrap();
				types.write_to_c_conversion_inline_suffix(w, &res_ty, Some(generics), false);
				writeln!(w, "\n}}").unwrap();
			},
			_ => {},
		}
	}
}

/// Convert "TraitA : TraitB" to a single function name and return type.
///
/// This is (obviously) somewhat over-specialized and only useful for TraitB's that only require a
/// single function (eg for serialization).
fn convert_trait_impl_field(trait_path: &str) -> (&'static str, String, &'static str) {
	match trait_path {
		"lightning::util::ser::Writeable" => ("Serialize the object into a byte array", "write".to_owned(), "crate::c_types::derived::CVec_u8Z"),
		_ => unimplemented!(),
	}
}

/// Companion to convert_trait_impl_field, write an assignment for the function defined by it for
/// `for_obj` which implements the the trait at `trait_path`.
fn write_trait_impl_field_assign<W: std::io::Write>(w: &mut W, trait_path: &str, for_obj: &syn::Ident) {
	match trait_path {
		"lightning::util::ser::Writeable" => {
			writeln!(w, "\t\twrite: {}_write_void,", for_obj).unwrap();
		},
		_ => unimplemented!(),
	}
}

/// Write out the impl block for a defined trait struct which has a supertrait
fn do_write_impl_trait<W: std::io::Write>(w: &mut W, trait_path: &str, _trait_name: &syn::Ident, for_obj: &str) {
	match trait_path {
		"lightning::util::ser::Writeable" => {
			writeln!(w, "impl {} for {} {{", trait_path, for_obj).unwrap();
			writeln!(w, "\tfn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), crate::c_types::io::Error> {{").unwrap();
			writeln!(w, "\t\tlet vec = (self.write)(self.this_arg);").unwrap();
			writeln!(w, "\t\tw.write_all(vec.as_slice())").unwrap();
			writeln!(w, "\t}}\n}}").unwrap();
			writeln!(w, "impl {} for {}Ref {{", trait_path, for_obj).unwrap();
			writeln!(w, "\tfn write<W: lightning::util::ser::Writer>(&self, w: &mut W) -> Result<(), crate::c_types::io::Error> {{").unwrap();
			writeln!(w, "\t\tlet vec = (self.0.write)(self.0.this_arg);").unwrap();
			writeln!(w, "\t\tw.write_all(vec.as_slice())").unwrap();
			writeln!(w, "\t}}\n}}").unwrap();
		},
		_ => panic!(),
	}
}

/// Returns true if an instance of the given type must never exist
fn is_type_unconstructable(path: &str) -> bool {
	path == "core::convert::Infallible" || path == "crate::c_types::NotConstructable"
}

// *******************************
// *** Per-Type Printing Logic ***
// *******************************

macro_rules! walk_supertraits { ($t: expr, $types: expr, ($( $($pat: pat)|* => $e: expr),*) ) => { {
	let types_opt: Option<&TypeResolver> = $types;
	// Traits whose C structs must be Clone because the mapped code requires parameters bounded
	// by them to be Clone are walked with a synthesized Clone supertrait (see
	// CrateTypes::clone_required_traits)
	let synthesized_clone: Option<syn::TypeParamBound> = match types_opt {
		Some(types) if types.crate_types.trait_requires_clone(&*$t) => Some(syn::parse_quote!(Clone)),
		_ => None,
	};
	let declared = if $t.colon_token.is_some() { Some($t.supertraits.iter()) } else { None };
	for st in declared.into_iter().flatten().chain(synthesized_clone.iter()) {
		match st {
			syn::TypeParamBound::Trait(supertrait) => {
				if supertrait.paren_token.is_some() || supertrait.lifetimes.is_some() {
					unimplemented!();
				}
				// First try to resolve path to find in-crate traits, but if that doesn't work
				// assume its a prelude trait (eg Clone, etc) and just use the single ident.
				if let Some(types) = types_opt {
					if let Some(path) = types.maybe_resolve_path(&supertrait.path, None) {
						let last_seg = supertrait.path.segments.iter().last().unwrap();
						match (&path as &str, &last_seg.ident, &last_seg.arguments) {
							$( $($pat)|* => $e, )*
						}
						continue;
					}
				}
				if let Some(ident) = supertrait.path.get_ident() {
					match (&format!("{}", ident) as &str, &ident, &syn::PathArguments::None) {
						$( $($pat)|* => $e, )*
					}
				} else if types_opt.is_some() {
					panic!("Supertrait unresolvable and not single-ident");
				}
			},
			syn::TypeParamBound::Lifetime(_) => unimplemented!(),
		}
	}
} } }

macro_rules! get_module_type_resolver {
	($type_in_module: expr, $crate_types: expr) => { {
		let module: &str = &$type_in_module;
		let mut module_iter = module.rsplitn(2, "::");
		module_iter.next().unwrap();
		let module = module_iter.next().unwrap();
		let imports = ImportResolver::new(module.splitn(2, "::").next().unwrap(), &$crate_types.lib_ast,
				module, &$crate_types.lib_ast.modules.get(module).unwrap().items);
		TypeResolver::new(module, imports, $crate_types)
	} }
}

/// Prints a C-mapped trait object containing a void pointer and a jump table for each function in
/// the original trait.
/// Implements the native Rust trait and relevant parent traits for the new C-mapped trait.
///
/// Finally, implements Deref<MappedTrait> for MappedTrait which allows its use in types which need
/// a concrete Deref to the Rust trait.
fn writeln_trait<'a, 'b, W: std::io::Write>(w: &mut W, t: &'a syn::ItemTrait, types: &mut TypeResolver<'b, 'a>, extra_headers: &mut File, cpp_headers: &mut File) {
	let trait_name = format!("{}", t.ident);
	let implementable;
	match export_status(&t.attrs) {
		ExportStatus::Export => { implementable = true; }
		ExportStatus::NotImplementable => { implementable = false; },
		ExportStatus::NoExport|ExportStatus::TestOnly => return,
	}
	writeln_docs(w, &t.attrs, "");

	let mut gen_types = GenericTypes::new(Some(format!("{}::{}", types.module_path, trait_name)));

	// Add functions which may be required for supertrait implementations.
	// Due to borrow checker limitations, we only support one in-crate supertrait here.
	let supertrait_name;
	let supertrait_resolver;
	walk_supertraits!(t, Some(&types), (
		(s, _i, _) => {
			if let Some(supertrait) = types.crate_types.traits.get(s) {
				supertrait_name = s.to_string();
				supertrait_resolver = get_module_type_resolver!(supertrait_name, types.crate_types);
				gen_types.learn_associated_types(&supertrait, &supertrait_resolver);
				break;
			}
		}
	) );

	assert!(gen_types.learn_generics(&t.generics, types));
	gen_types.learn_associated_types(&t, types);

	writeln!(w, "#[repr(C)]\npub struct {} {{", trait_name).unwrap();
	writeln!(w, "\t/// An opaque pointer which is passed to your function implementations as an argument.").unwrap();
	writeln!(w, "\t/// This has no meaning in the LDK, and can be NULL or any other value.").unwrap();
	writeln!(w, "\tpub this_arg: *mut c_void,").unwrap();
	// We store every field's (name, Option<clone_fn>, docs) except this_arg, used in Clone generation
	// docs is only set if its a function which should be callable on the object itself in C++
	let mut generated_fields = Vec::new();
	for item in t.items.iter() {
		match item {
			&syn::TraitItem::Method(ref m) => {
				match export_status(&m.attrs) {
					ExportStatus::NoExport => {
						// NoExport in this context means we'll hit an unimplemented!() at runtime,
						// so bail out.
						unimplemented!();
					},
					ExportStatus::Export => {},
					ExportStatus::TestOnly => continue,
					ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
				}

				let mut meth_gen_types = gen_types.push_ctx();
				assert!(meth_gen_types.learn_generics(&m.sig.generics, types));

				writeln_fn_docs(w, &m.attrs, "\t", types, Some(&meth_gen_types), m.sig.inputs.iter(), &m.sig.output);

				if let syn::ReturnType::Type(_, rtype) = &m.sig.output {
					if let syn::Type::Reference(r) = &**rtype {
						// We have to do quite a dance for trait functions which return references
						// - they ultimately require us to have a native Rust object stored inside
						// our concrete trait to return a reference to. However, users may wish to
						// update the value to be returned each time the function is called (or, to
						// make C copies of Rust impls equivalent, we have to be able to).
						//
						// Thus, we store a copy of the C-mapped type (which is just a pointer to
						// the Rust type and a flag to indicate whether deallocation needs to
						// happen) as well as provide an Option<>al function pointer which is
						// called when the trait method is called which allows updating on the fly.
						write!(w, "\tpub {}: core::cell::UnsafeCell<", m.sig.ident).unwrap();
						generated_fields.push((format!("{}", m.sig.ident), Some(("Clone::clone(unsafe { &*core::cell::UnsafeCell::get(".to_owned(), ")}).into()")), None));
						types.write_c_type(w, &*r.elem, Some(&meth_gen_types), false);
						writeln!(w, ">,").unwrap();
						writeln!(w, "\t/// Fill in the {} field as a reference to it will be given to Rust after this returns", m.sig.ident).unwrap();
						writeln!(w, "\t/// Note that this takes a pointer to this object, not the this_ptr like other methods do").unwrap();
						writeln!(w, "\t/// This function pointer may be NULL if {} is filled in when this object is created and never needs updating.", m.sig.ident).unwrap();
						writeln!(w, "\tpub set_{}: Option<extern \"C\" fn(&{})>,", m.sig.ident, trait_name).unwrap();
						generated_fields.push((format!("set_{}", m.sig.ident), None, None));
						// Note that cbindgen will now generate
						// typedef struct Thing {..., set_thing: (const struct Thing*), ...} Thing;
						// which does not compile since Thing is not defined before it is used.
						writeln!(extra_headers, "struct LDK{};", trait_name).unwrap();
						continue;
					}
				}

				let mut cpp_docs = Vec::new();
				writeln_fn_docs(&mut cpp_docs, &m.attrs, "\t * ", types, Some(&meth_gen_types), m.sig.inputs.iter(), &m.sig.output);
				let docs_string = "\t/**\n".to_owned() + &String::from_utf8(cpp_docs).unwrap().replace("///", "") + "\t */\n";

				write!(w, "\tpub {}: extern \"C\" fn (", m.sig.ident).unwrap();
				generated_fields.push((format!("{}", m.sig.ident), None, Some(docs_string)));
				write_method_params(w, &m.sig, "c_void", types, Some(&meth_gen_types), true, false, false);
				writeln!(w, ",").unwrap();
			},
			&syn::TraitItem::Type(_) => {},
			_ => unimplemented!(),
		}
	}
	// Add functions which may be required for supertrait implementations.
	walk_supertraits!(t, Some(&types), (
		("Clone", _, _) => {
			writeln!(w, "\t/// Called, if set, after this {} has been cloned into a duplicate object.", trait_name).unwrap();
			writeln!(w, "\t/// The new {} is provided, and should be mutated as needed to perform a", trait_name).unwrap();
			writeln!(w, "\t/// deep copy of the object pointed to by this_arg or avoid any double-freeing.").unwrap();
			writeln!(w, "\tpub cloned: Option<extern \"C\" fn (new_{}: &mut {})>,", trait_name, trait_name).unwrap();
			generated_fields.push(("cloned".to_owned(), None, None));
		},
		("std::cmp::Eq", _, _)|("core::cmp::Eq", _, _) => {
			let eq_docs = "Checks if two objects are equal given this object's this_arg pointer and another object.";
			writeln!(w, "\t/// {}", eq_docs).unwrap();
			writeln!(w, "\tpub eq: extern \"C\" fn (this_arg: *const c_void, other_arg: &{}) -> bool,", trait_name).unwrap();
			generated_fields.push(("eq".to_owned(), None, Some(format!("\t/** {} */\n", eq_docs))));
		},
		("std::hash::Hash", _, _)|("core::hash::Hash", _, _) => {
			let hash_docs_a = "Calculate a succinct non-cryptographic hash for an object given its this_arg pointer.";
			let hash_docs_b = "This is used, for example, for inclusion of this object in a hash map.";
			writeln!(w, "\t/// {}", hash_docs_a).unwrap();
			writeln!(w, "\t/// {}", hash_docs_b).unwrap();
			writeln!(w, "\tpub hash: extern \"C\" fn (this_arg: *const c_void) -> u64,").unwrap();
			generated_fields.push(("hash".to_owned(), None,
				Some(format!("\t/**\n\t * {}\n\t * {}\n\t */\n", hash_docs_a, hash_docs_b))));
		},
		("Send", _, _) => {}, ("Sync", _, _) => {},
		("std::fmt::Debug", _, _)|("core::fmt::Debug", _, _) => {
			let debug_docs = "Return a human-readable \"debug\" string describing this object";
			writeln!(w, "\t/// {}", debug_docs).unwrap();
			writeln!(w, "\tpub debug_str: extern \"C\" fn (this_arg: *const c_void) -> crate::c_types::Str,").unwrap();
			generated_fields.push(("debug_str".to_owned(), None,
				Some(format!("\t/**\n\t * {}\n\t */\n", debug_docs))));
		},
		(s, i, _) => {
			// TODO: Both of the below should expose supertrait methods in C++, but doing so is
			// nontrivial.
			generated_fields.push(if types.crate_types.traits.get(s).is_none() {
				let (docs, name, ret) = convert_trait_impl_field(s);
				writeln!(w, "\t/// {}", docs).unwrap();
				writeln!(w, "\tpub {}: extern \"C\" fn (this_arg: *const c_void) -> {},", name, ret).unwrap();
				(name, None, None) // Assume clonable
			} else {
				// For in-crate supertraits, just store a C-mapped copy of the supertrait as a member.
				writeln!(w, "\t/// Implementation of {} for this object.", i).unwrap();
				let is_clonable = types.is_clonable(s);
				writeln!(w, "\tpub {}: crate::{},", i, s).unwrap();
				(format!("{}", i), if !is_clonable {
					Some((format!("crate::{}_clone_fields(", s), ")"))
				} else { None }, None)
			});
		}
	) );
	writeln!(w, "\t/// Frees any resources associated with this object given its this_arg pointer.").unwrap();
	writeln!(w, "\t/// Does not need to free the outer struct containing function pointers and may be NULL is no resources need to be freed.").unwrap();
	writeln!(w, "\tpub free: Option<extern \"C\" fn(this_arg: *mut c_void)>,").unwrap();
	generated_fields.push(("free".to_owned(), None, None));
	writeln!(w, "}}").unwrap();

	macro_rules! impl_trait_for_c {
		($t: expr, $impl_accessor: expr, $type_resolver: expr, $generic_impls: expr) => {
			let mut trait_gen_types = gen_types.push_ctx();
			assert!(trait_gen_types.learn_generics_with_impls(&$t.generics, $generic_impls, $type_resolver));

			let mut ref_types = HashSet::new();
			for item in $t.items.iter() {
				if let syn::TraitItem::Type(ref t) = &item {
					if t.default.is_some() || t.generics.lt_token.is_some() { panic!("10"); }
					let mut bounds_iter = t.bounds.iter();
					loop {
						match bounds_iter.next().unwrap() {
							syn::TypeParamBound::Trait(tr) => {
								match $type_resolver.resolve_path(&tr.path, None).as_str() {
									"core::ops::Deref"|"core::ops::DerefMut"|"std::ops::Deref"|"std::ops::DerefMut" => {
										// Handle cases like
										// trait A {
										//  type B;
										//  type C: Deref<Target = Self::B>;
										// }
										// by tracking if we have any B's here and making them
										// the *Ref types below.
										if let syn::PathArguments::AngleBracketed(args) = &tr.path.segments.iter().last().unwrap().arguments {
											if let syn::GenericArgument::Binding(bind) = args.args.iter().last().unwrap() {
												assert_eq!(format!("{}", bind.ident), "Target");
												if let syn::Type::Path(p) = &bind.ty {
													assert!(p.qself.is_none());
													let mut segs = p.path.segments.iter();
													assert_eq!(format!("{}", segs.next().unwrap().ident), "Self");
													ref_types.insert(format!("{}", segs.next().unwrap().ident));
													assert!(segs.next().is_none());
												} else { panic!(); }
											}
										}
									},
									_ => {},
								}
								break;
							}
							syn::TypeParamBound::Lifetime(_) => {},
						}
					}
				}
			}

			for item in $t.items.iter() {
				match item {
					syn::TraitItem::Method(m) => {
						if let ExportStatus::TestOnly = export_status(&m.attrs) { continue; }
						if m.sig.constness.is_some() || m.sig.asyncness.is_some() || m.sig.unsafety.is_some() ||
								m.sig.abi.is_some() || m.sig.variadic.is_some() {
							panic!("1");
						}
						let mut meth_gen_types = trait_gen_types.push_ctx();
						assert!(meth_gen_types.learn_generics(&m.sig.generics, $type_resolver));
						// Note that we do *not* use the method generics when printing "native"
						// rust parts - if the method is generic, we need to print a generic
						// method.
						write!(w, "\tfn {}", m.sig.ident).unwrap();
						$type_resolver.write_rust_generic_param(w, Some(&gen_types), m.sig.generics.params.iter());
						write!(w, "(").unwrap();
						for inp in m.sig.inputs.iter() {
							match inp {
								syn::FnArg::Receiver(recv) => {
									if !recv.attrs.is_empty() || recv.reference.is_none() { panic!("2"); }
									write!(w, "&").unwrap();
									if let Some(lft) = &recv.reference.as_ref().unwrap().1 {
										write!(w, "'{} ", lft.ident).unwrap();
									}
									if recv.mutability.is_some() {
										write!(w, "mut self").unwrap();
									} else {
										write!(w, "self").unwrap();
									}
								},
								syn::FnArg::Typed(arg) => {
									if !arg.attrs.is_empty() { panic!("3"); }
									match &*arg.pat {
										syn::Pat::Ident(ident) => {
											if !ident.attrs.is_empty() || ident.by_ref.is_some() ||
													ident.mutability.is_some() || ident.subpat.is_some() {
												panic!("4");
											}
											write!(w, ", mut {}{}: ", if $type_resolver.skip_arg(&*arg.ty, Some(&meth_gen_types)) { "_" } else { "" }, ident.ident).unwrap();
										}
										_ => panic!("5"),
									}
									$type_resolver.write_rust_type(w, Some(&gen_types), &*arg.ty, false);
								}
							}
						}
						write!(w, ")").unwrap();
						match &m.sig.output {
							syn::ReturnType::Type(_, rtype) => {
								write!(w, " -> ").unwrap();
								$type_resolver.write_rust_type(w, Some(&gen_types), &*rtype, false)
							},
							_ => {},
						}
						write!(w, " {{\n\t\t").unwrap();
						match export_status(&m.attrs) {
							ExportStatus::NoExport => {
								panic!("6");
							},
							_ => {},
						}
						if let syn::ReturnType::Type(_, rtype) = &m.sig.output {
							if let syn::Type::Reference(r) = &**rtype {
								assert_eq!(m.sig.inputs.len(), 1); // Must only take self!
								writeln!(w, "if let Some(f) = self{}.set_{} {{", $impl_accessor, m.sig.ident).unwrap();
								writeln!(w, "\t\t\t(f)(&self{});", $impl_accessor).unwrap();
								write!(w, "\t\t}}\n\t\t").unwrap();
								$type_resolver.write_from_c_conversion_to_ref_prefix(w, &*r.elem, Some(&meth_gen_types));
								write!(w, "unsafe {{ &*self{}.{}.get() }}", $impl_accessor, m.sig.ident).unwrap();
								$type_resolver.write_from_c_conversion_to_ref_suffix(w, &*r.elem, Some(&meth_gen_types));
								writeln!(w, "\n\t}}").unwrap();
								continue;
							}
						}
						write_method_var_decl_body(w, &m.sig, "\t", $type_resolver, Some(&meth_gen_types), true);
						write!(w, "(self{}.{})(", $impl_accessor, m.sig.ident).unwrap();
						let mut args = Vec::new();
						write_method_call_params(&mut args, &m.sig, "\t", $type_resolver, Some(&meth_gen_types), "", true, "");
						w.write_all(String::from_utf8(args).unwrap().replace("self", &format!("self{}", $impl_accessor)).as_bytes()).unwrap();

						writeln!(w, "\n\t}}").unwrap();
					},
					&syn::TraitItem::Type(ref t) => {
						if t.default.is_some() || t.generics.lt_token.is_some() { panic!("10"); }
						let mut bounds_iter = t.bounds.iter();
						loop {
							match bounds_iter.next().unwrap() {
								syn::TypeParamBound::Trait(tr) => {
									write!(w, "\ttype {} = crate::{}", t.ident, $type_resolver.resolve_path(&tr.path, Some(&gen_types))).unwrap();
									if ref_types.contains(&format!("{}", t.ident)) {
										write!(w, "Ref").unwrap();
									}
									writeln!(w, ";").unwrap();
									for bound in bounds_iter {
										if let syn::TypeParamBound::Trait(t) = bound {
											// We only allow for `Sized` here.
											assert_eq!(t.path.segments.len(), 1);
											assert_eq!(format!("{}", t.path.segments[0].ident), "Sized");
										}
									}
									break;
								},
								syn::TypeParamBound::Lifetime(_) => {},
							}
						}
					},
					_ => panic!("12"),
				}
			}
		}
	}

	writeln!(w, "unsafe impl Send for {} {{}}", trait_name).unwrap();
	writeln!(w, "unsafe impl Sync for {} {{}}", trait_name).unwrap();

	writeln!(w, "#[allow(unused)]").unwrap();
	writeln!(w, "pub(crate) fn {}_clone_fields(orig: &{}) -> {} {{", trait_name, trait_name, trait_name).unwrap();
	writeln!(w, "\t{} {{", trait_name).unwrap();
	writeln!(w, "\t\tthis_arg: orig.this_arg,").unwrap();
	for (field, clone_fn, _) in generated_fields.iter() {
		if let Some((pfx, sfx)) = clone_fn {
			// If the field isn't clonable, blindly assume its a trait and hope for the best.
			writeln!(w, "\t\t{}: {}&orig.{}{},", field, pfx, field, sfx).unwrap();
		} else {
			writeln!(w, "\t\t{}: Clone::clone(&orig.{}),", field, field).unwrap();
		}
	}
	writeln!(w, "\t}}\n}}").unwrap();

	// Implement supertraits for the C-mapped struct.
	walk_supertraits!(t, Some(&types), (
		("std::cmp::Eq", _, _)|("core::cmp::Eq", _, _) => {
			writeln!(w, "impl core::cmp::Eq for {} {{}}", trait_name).unwrap();
			writeln!(w, "impl core::cmp::PartialEq for {} {{", trait_name).unwrap();
			writeln!(w, "\tfn eq(&self, o: &Self) -> bool {{ (self.eq)(self.this_arg, o) }}\n}}").unwrap();
			writeln!(w, "impl core::cmp::Eq for {}Ref {{}}", trait_name).unwrap();
			writeln!(w, "impl core::cmp::PartialEq for {}Ref {{", trait_name).unwrap();
			writeln!(w, "\tfn eq(&self, o: &Self) -> bool {{ (self.0.eq)(self.0.this_arg, &o.0) }}\n}}").unwrap();
		},
		("std::hash::Hash", _, _)|("core::hash::Hash", _, _) => {
			writeln!(w, "impl core::hash::Hash for {} {{", trait_name).unwrap();
			writeln!(w, "\tfn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {{ hasher.write_u64((self.hash)(self.this_arg)) }}\n}}").unwrap();
			writeln!(w, "impl core::hash::Hash for {}Ref {{", trait_name).unwrap();
			writeln!(w, "\tfn hash<H: core::hash::Hasher>(&self, hasher: &mut H) {{ hasher.write_u64((self.0.hash)(self.0.this_arg)) }}\n}}").unwrap();
		},
		("Send", _, _) => {}, ("Sync", _, _) => {},
		("Clone", _, _) => {
			writeln!(w, "#[no_mangle]").unwrap();
			writeln!(w, "/// Creates a copy of a {}", trait_name).unwrap();
			writeln!(w, "pub extern \"C\" fn {}_clone(orig: &{}) -> {} {{", trait_name, trait_name, trait_name).unwrap();
			writeln!(w, "\tlet mut res = {}_clone_fields(orig);", trait_name).unwrap();
			writeln!(w, "\tif let Some(f) = orig.cloned {{ (f)(&mut res) }};").unwrap();
			writeln!(w, "\tres\n}}").unwrap();
			writeln!(w, "impl Clone for {} {{", trait_name).unwrap();
			writeln!(w, "\tfn clone(&self) -> Self {{").unwrap();
			writeln!(w, "\t\t{}_clone(self)", trait_name).unwrap();
			writeln!(w, "\t}}\n}}").unwrap();
			writeln!(w, "impl Clone for {}Ref {{", trait_name).unwrap();
			writeln!(w, "\tfn clone(&self) -> Self {{").unwrap();
			writeln!(w, "\t\tSelf({}_clone(&self.0))", trait_name).unwrap();
			writeln!(w, "\t}}\n}}").unwrap();
		},
		("std::fmt::Debug", _, _)|("core::fmt::Debug", _, _) => {
			writeln!(w, "impl core::fmt::Debug for {} {{", trait_name).unwrap();
			writeln!(w, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {{").unwrap();
			writeln!(w, "\t\tf.write_str((self.debug_str)(self.this_arg).into_str())").unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
			writeln!(w, "impl core::fmt::Debug for {}Ref {{", trait_name).unwrap();
			writeln!(w, "\tfn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {{").unwrap();
			writeln!(w, "\t\tf.write_str((self.0.debug_str)(self.0.this_arg).into_str())").unwrap();
			writeln!(w, "\t}}").unwrap();
			writeln!(w, "}}").unwrap();
		},
		(s, i, generic_args) => {
			if let Some(supertrait) = types.crate_types.traits.get(s) {
				let resolver = get_module_type_resolver!(s, types.crate_types);
				macro_rules! impl_supertrait {
					($s: expr, $supertrait: expr, $i: expr, $generic_args: expr) => {
						let resolver = get_module_type_resolver!($s, types.crate_types);

						// Blindly assume that the same imports where `supertrait` is defined are also
						// imported here. This will almost certainly break at some point, but it should be
						// a compilation failure when it does so.
						// As with the trait itself, skip the impl on the struct when a deref
						// blanket impl provides it for us.
						if !types.crate_types.is_deref_impld($s) {
							write!(w, "impl").unwrap();
							maybe_write_lifetime_generics(w, &$supertrait.generics, types);
							write!(w, " {}", $s).unwrap();
							maybe_write_generics(w, &$supertrait.generics, $generic_args, types, false);
							writeln!(w, " for {} {{", trait_name).unwrap();
							impl_trait_for_c!($supertrait, format!(".{}", $i), &resolver, $generic_args);
							writeln!(w, "}}").unwrap();
						}

						write!(w, "impl").unwrap();
						maybe_write_lifetime_generics(w, &$supertrait.generics, types);
						write!(w, " {}", $s).unwrap();
						maybe_write_generics(w, &$supertrait.generics, $generic_args, types, false);
						writeln!(w, " for {}Ref {{", trait_name).unwrap();
						impl_trait_for_c!($supertrait, format!(".0.{}", $i), &resolver, $generic_args);
						writeln!(w, "}}").unwrap();
					}
				}
				impl_supertrait!(s, supertrait, i, generic_args);
				walk_supertraits!(supertrait, Some(&resolver), (
					(s, supertrait_i, generic_args) => {
						if let Some(supertrait) = types.crate_types.traits.get(s) {
							impl_supertrait!(s, supertrait, format!("{}.{}", i, supertrait_i), generic_args);
						}
					}
				) );
			} else {
				do_write_impl_trait(w, s, i, &trait_name);
			}
		}
	) );

	// Finally, implement the original Rust trait for the newly created mapped trait.
	writeln!(w, "\nuse {}::{} as rust{};", types.module_path, t.ident, trait_name).unwrap();
	let deref_impld = types.crate_types.is_deref_impld(&format!("{}::{}", types.module_path, t.ident));
	if implementable {
		// If the crate provides a blanket implementation of the trait for any type which derefs
		// to an implementation, our struct gets its implementation via its `Deref` to the `*Ref`
		// type, and defining our own would conflict.
		if !deref_impld {
			write!(w, "impl").unwrap();
			maybe_write_lifetime_generics(w, &t.generics, types);
			write!(w, " rust{}", t.ident).unwrap();
			maybe_write_generics(w, &t.generics, &syn::PathArguments::None, types, false);
			writeln!(w, " for {} {{", trait_name).unwrap();
			impl_trait_for_c!(t, "", types, &syn::PathArguments::None);
			writeln!(w, "}}\n").unwrap();
		}

		writeln!(w, "pub struct {}Ref({});", trait_name, trait_name).unwrap();
		write!(w, "impl").unwrap();
		maybe_write_lifetime_generics(w, &t.generics, types);
		write!(w, " rust{}", t.ident).unwrap();
		maybe_write_generics(w, &t.generics, &syn::PathArguments::None, types, false);
		writeln!(w, " for {}Ref {{", trait_name).unwrap();
		impl_trait_for_c!(t, ".0", types, &syn::PathArguments::None);
		writeln!(w, "}}\n").unwrap();

		writeln!(w, "// We're essentially a pointer already, or at least a set of pointers, so allow us to be used").unwrap();
		writeln!(w, "// directly as a Deref trait in higher-level structs:").unwrap();
		writeln!(w, "impl core::ops::Deref for {} {{\n\ttype Target = {}Ref;", trait_name, trait_name).unwrap();
		writeln!(w, "\tfn deref(&self) -> &Self::Target {{\n\t\tunsafe {{ &*(self as *const _ as *const {}Ref) }}\n\t}}\n}}", trait_name).unwrap();
		writeln!(w, "impl core::ops::DerefMut for {} {{", trait_name).unwrap();
		writeln!(w, "\tfn deref_mut(&mut self) -> &mut {}Ref {{\n\t\tunsafe {{ &mut *(self as *mut _ as *mut {}Ref) }}\n\t}}\n}}", trait_name, trait_name).unwrap();
	}

	writeln!(w, "/// Calls the free function if one is set").unwrap();
	writeln!(w, "#[no_mangle]\npub extern \"C\" fn {}_free(this_ptr: {}) {{ }}", trait_name, trait_name).unwrap();
	writeln!(w, "impl Drop for {} {{", trait_name).unwrap();
	writeln!(w, "\tfn drop(&mut self) {{").unwrap();
	writeln!(w, "\t\tif let Some(f) = self.free {{").unwrap();
	writeln!(w, "\t\t\tf(self.this_arg);").unwrap();
	writeln!(w, "\t\t}}\n\t}}\n}}").unwrap();

	write_cpp_wrapper(cpp_headers, &trait_name, true, Some(generated_fields.drain(..)
		.filter_map(|(name, _, docs)| if let Some(docs) = docs { Some((name, docs)) } else { None }).collect()));
}

/// Write out a simple "opaque" type (eg structs) which contain a pointer to the native Rust type
/// and a flag to indicate whether Drop'ing the mapped struct drops the underlying Rust type.
///
/// Also writes out a _free function and a C++ wrapper which handles calling _free.
fn writeln_opaque<W: std::io::Write>(w: &mut W, ident: &syn::Ident, struct_name: &str, generics: &syn::Generics, attrs: &[syn::Attribute], types: &TypeResolver, extra_headers: &mut File, cpp_headers: &mut File) {
	// If we directly read the original type by its original name, cbindgen hits
	// https://github.com/eqrion/cbindgen/issues/286 Thus, instead, we import it as a temporary
	// name and then reference it by that name, which works around the issue.
	write!(w, "\nuse {}::{} as native{}Import;\npub(crate) type native{} = native{}Import", types.module_path, ident, ident, ident, ident).unwrap();
	maybe_write_generics(w, &generics, &syn::PathArguments::None, &types, true);
	writeln!(w, ";\n").unwrap();
	writeln!(extra_headers, "struct native{}Opaque;\ntypedef struct native{}Opaque LDKnative{};", ident, ident, ident).unwrap();
	writeln_docs(w, &attrs, "");
	writeln!(w, "#[must_use]\n#[repr(C)]\npub struct {} {{", struct_name).unwrap();
	writeln!(w, "\t/// A pointer to the opaque Rust object.\n").unwrap();
	writeln!(w, "\t/// Nearly everywhere, inner must be non-null, however in places where").unwrap();
	writeln!(w, "\t/// the Rust equivalent takes an Option, it may be set to null to indicate None.").unwrap();
	writeln!(w, "\tpub inner: *mut native{},", ident).unwrap();
	writeln!(w, "\t/// Indicates that this is the only struct which contains the same pointer.\n").unwrap();
	writeln!(w, "\t/// Rust functions which take ownership of an object provided via an argument require").unwrap();
	writeln!(w, "\t/// this to be true and invalidate the object pointed to by inner.").unwrap();
	writeln!(w, "\tpub is_owned: bool,").unwrap();
	writeln!(w, "}}\n").unwrap();

	writeln!(w, "impl core::ops::Deref for {} {{", struct_name).unwrap();
	writeln!(w, "\ttype Target = native{};", struct_name).unwrap();
	writeln!(w, "\tfn deref(&self) -> &Self::Target {{ unsafe {{ &*ObjOps::untweak_ptr(self.inner) }} }}").unwrap();
	writeln!(w, "}}").unwrap();

	writeln!(w, "unsafe impl core::marker::Send for {} {{ }}", struct_name).unwrap();
	writeln!(w, "unsafe impl core::marker::Sync for {} {{ }}", struct_name).unwrap();

	writeln!(w, "impl Drop for {} {{\n\tfn drop(&mut self) {{", struct_name).unwrap();
	writeln!(w, "\t\tif self.is_owned && !<*mut native{}>::is_null(self.inner) {{", ident).unwrap();
	writeln!(w, "\t\t\tlet _ = unsafe {{ Box::from_raw(ObjOps::untweak_ptr(self.inner)) }};\n\t\t}}\n\t}}\n}}").unwrap();

	writeln!(w, "/// Frees any resources used by the {}, if is_owned is set and inner is non-NULL.", struct_name).unwrap();
	writeln!(w, "#[no_mangle]\npub extern \"C\" fn {}_free(this_obj: {}) {{ }}", struct_name, struct_name).unwrap();
	writeln!(w, "#[allow(unused)]").unwrap();
	writeln!(w, "/// Used only if an object of this type is returned as a trait impl by a method").unwrap();
	writeln!(w, "pub(crate) extern \"C\" fn {}_free_void(this_ptr: *mut c_void) {{", struct_name).unwrap();
	writeln!(w, "\tlet _ = unsafe {{ Box::from_raw(this_ptr as *mut native{}) }};\n}}", struct_name).unwrap();

	writeln!(w, "#[allow(unused)]").unwrap();
	writeln!(w, "impl {} {{", struct_name).unwrap();
	writeln!(w, "\tpub(crate) fn get_native_ref(&self) -> &'static native{} {{", struct_name).unwrap();
	writeln!(w, "\t\tunsafe {{ &*ObjOps::untweak_ptr(self.inner) }}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "\tpub(crate) fn get_native_mut_ref(&self) -> &'static mut native{} {{", struct_name).unwrap();
	writeln!(w, "\t\tunsafe {{ &mut *ObjOps::untweak_ptr(self.inner) }}").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "\t/// When moving out of the pointer, we have to ensure we aren't a reference, this makes that easy").unwrap();
	writeln!(w, "\tpub(crate) fn take_inner(mut self) -> *mut native{} {{", struct_name).unwrap();
	writeln!(w, "\t\tassert!(self.is_owned);").unwrap();
	writeln!(w, "\t\tlet ret = ObjOps::untweak_ptr(self.inner);").unwrap();
	writeln!(w, "\t\tself.inner = core::ptr::null_mut();").unwrap();
	writeln!(w, "\t\tret").unwrap();
	writeln!(w, "\t}}").unwrap();
	writeln!(w, "\tpub(crate) fn as_ref_to(&self) -> Self {{").unwrap();
	writeln!(w, "\t\tSelf {{ inner: self.inner, is_owned: false }}").unwrap();
	writeln!(w, "\t}}\n}}").unwrap();

	let full_path = format!("{}::{}", types.module_path, ident);
	if types.crate_types.clone_required_implementors.contains(&full_path) && !types.crate_types.is_clonable(&format!("crate::{}", full_path)) {
		writeln!(w, "// References to this object are passed for parameters which the mapped code requires to be").unwrap();
		writeln!(w, "// Clone. As the underlying object is not, clones are further non-owning references to it.").unwrap();
		writeln!(w, "impl Clone for {} {{", struct_name).unwrap();
		writeln!(w, "\tfn clone(&self) -> Self {{ self.as_ref_to() }}").unwrap();
		writeln!(w, "}}").unwrap();
	}

	write_cpp_wrapper(cpp_headers, &format!("{}", ident), true, None);
}

/// Writes out all the relevant mappings for a Rust struct, deferring to writeln_opaque to generate
/// the struct itself, and then writing getters and setters for public, understood-type fields and
/// a constructor if every field is public.
fn writeln_struct<'a, 'b, W: std::io::Write>(w: &mut W, s: &'a syn::ItemStruct, types: &mut TypeResolver<'b, 'a>, extra_headers: &mut File, cpp_headers: &mut File) {
	if export_status(&s.attrs) != ExportStatus::Export { return; }

	let struct_name = &format!("{}", s.ident);
	let mut self_path_segs = syn::punctuated::Punctuated::new();
	self_path_segs.push(s.ident.clone().into());
	let self_path = syn::Path { leading_colon: None, segments: self_path_segs};
	let mut gen_types = GenericTypes::new(Some(types.resolve_path(&self_path, None)));
	if !gen_types.learn_generics(&s.generics, types) {
		eprintln!("Not exporting {} as its generic parameters are not understood (any aliases of it are exported instead)", s.ident);
		return;
	}
	writeln_opaque(w, &s.ident, struct_name, &s.generics, &s.attrs, types, extra_headers, cpp_headers);
	writeln_struct_fields(w, struct_name, &s.ident, &s.fields, &gen_types, types);
}

/// Writes getters and setters for the public, understood-type fields of a struct (or of an
/// alias of a generic struct, with its parameters resolved per the alias) exported as
/// `struct_name`, and a constructor if every field is public.
fn writeln_struct_fields<W: std::io::Write>(w: &mut W, struct_name: &str, native_ident: &syn::Ident, s_fields: &syn::Fields, gen_types: &GenericTypes, types: &mut TypeResolver) {
	let mut all_fields_settable = true;
	macro_rules! define_field {
		($new_name: expr, $real_name: expr, $field: expr) => {
			if let syn::Visibility::Public(_) = $field.vis {
				let export = export_status(&$field.attrs);
				match export {
					ExportStatus::Export => {},
					ExportStatus::NoExport|ExportStatus::TestOnly => {
						all_fields_settable = false;
						continue
					},
					ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
				}

				if let Some(ref_type) = types.create_ownable_reference(&$field.ty, Some(gen_types)) {
					if types.understood_c_type(&ref_type, Some(gen_types)) {
						writeln_arg_docs(w, &$field.attrs, "", types, Some(gen_types), vec![].drain(..), Some(&ref_type));
						write!(w, "#[no_mangle]\npub extern \"C\" fn {}_get_{}(this_ptr: &{}) -> ", struct_name, $new_name, struct_name).unwrap();
						types.write_c_type(w, &ref_type, Some(gen_types), true);
						write!(w, " {{\n\tlet mut inner_val = &mut {}::get_native_mut_ref(this_ptr).{};\n\t", struct_name, $real_name).unwrap();
						let local_var = types.write_to_c_conversion_from_ownable_ref_new_var(w, &format_ident!("inner_val"), &ref_type, Some(gen_types));
						if local_var { write!(w, "\n\t").unwrap(); }
						types.write_to_c_conversion_inline_prefix(w, &ref_type, Some(gen_types), true);
						write!(w, "inner_val").unwrap();
						types.write_to_c_conversion_inline_suffix(w, &ref_type, Some(gen_types), true);
						writeln!(w, "\n}}").unwrap();
					} else {
						// If the type isn't reference-able, but is clonable, export a getter that just clones
						if types.understood_c_type(&$field.ty, Some(gen_types)) {
							let mut v = Vec::new();
							types.write_c_type(&mut v, &$field.ty, Some(gen_types), true);
							let s = String::from_utf8(v).unwrap();
							if types.is_clonable(&s) {
								writeln_arg_docs(w, &$field.attrs, "", types, Some(gen_types), vec![].drain(..), Some(&$field.ty));
								writeln!(w, "///\n/// Returns a copy of the field.").unwrap();
								write!(w, "#[no_mangle]\npub extern \"C\" fn {}_get_{}(this_ptr: &{}) -> {}", struct_name, $new_name, struct_name, s).unwrap();
								write!(w, " {{\n\tlet mut inner_val = {}::get_native_mut_ref(this_ptr).{}.clone();\n\t", struct_name, $real_name).unwrap();
								let local_var = types.write_to_c_conversion_new_var(w, &format_ident!("inner_val"), &$field.ty, Some(gen_types), true);
								if local_var { write!(w, "\n\t").unwrap(); }
								types.write_to_c_conversion_inline_prefix(w, &$field.ty, Some(gen_types), true);
								write!(w, "inner_val").unwrap();
								types.write_to_c_conversion_inline_suffix(w, &$field.ty, Some(gen_types), true);
								writeln!(w, "\n}}").unwrap();
							}
						}
					}
				}

				if types.understood_c_type(&$field.ty, Some(gen_types)) {
					writeln_arg_docs(w, &$field.attrs, "", types, Some(gen_types), vec![("val".to_owned(), &$field.ty)].drain(..), None);
					write!(w, "#[no_mangle]\npub extern \"C\" fn {}_set_{}(this_ptr: &mut {}, mut val: ", struct_name, $new_name, struct_name).unwrap();
					types.write_c_type(w, &$field.ty, Some(gen_types), false);
					write!(w, ") {{\n\t").unwrap();
					let local_var = types.write_from_c_conversion_new_var(w, &format_ident!("val"), &$field.ty, Some(gen_types));
					if local_var { write!(w, "\n\t").unwrap(); }
					write!(w, "unsafe {{ &mut *ObjOps::untweak_ptr(this_ptr.inner) }}.{} = ", $real_name).unwrap();
					types.write_from_c_conversion_prefix(w, &$field.ty, Some(gen_types));
					write!(w, "val").unwrap();
					types.write_from_c_conversion_suffix(w, &$field.ty, Some(gen_types));
					writeln!(w, ";\n}}").unwrap();
				} else { all_fields_settable = false; }
			} else { all_fields_settable = false; }
		}
	}

	match s_fields {
		syn::Fields::Named(fields) => {
			for field in fields.named.iter() {
				if let Some(ident) = &field.ident {
					define_field!(ident, ident, field);
				} else { all_fields_settable = false; }
			}
		}
		syn::Fields::Unnamed(fields) => {
			for (idx, field) in fields.unnamed.iter().enumerate() {
				define_field!(('a' as u8 + idx as u8) as char, ('0' as u8 + idx as u8) as char, field);
			}
		}
		syn::Fields::Unit => {},
	}

	if all_fields_settable {
		// Build a constructor!
		writeln!(w, "/// Constructs a new {} given each field", struct_name).unwrap();
		match s_fields {
			syn::Fields::Named(fields) => {
				writeln_arg_docs(w, &[], "", types, Some(gen_types),
					fields.named.iter().map(|field| (format!("{}_arg", field.ident.as_ref().unwrap()), &field.ty)),
					None);
			},
			syn::Fields::Unnamed(fields) => {
				writeln_arg_docs(w, &[], "", types, Some(gen_types),
					fields.unnamed.iter().enumerate().map(|(idx, field)| (format!("{}_arg", ('a' as u8 + idx as u8)), &field.ty)),
					None);
			},
			syn::Fields::Unit => {},
		}
		write!(w, "#[must_use]\n#[no_mangle]\npub extern \"C\" fn {}_new(", struct_name).unwrap();

		match s_fields {
			syn::Fields::Named(fields) => {
				for (idx, field) in fields.named.iter().enumerate() {
					if idx != 0 { write!(w, ", ").unwrap(); }
					write!(w, "mut {}_arg: ", field.ident.as_ref().unwrap()).unwrap();
					types.write_c_type(w, &field.ty, Some(gen_types), false);
				}
			}
			syn::Fields::Unnamed(fields) => {
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if idx != 0 { write!(w, ", ").unwrap(); }
					write!(w, "mut {}_arg: ", ('a' as u8 + idx as u8) as char).unwrap();
					types.write_c_type(w, &field.ty, Some(gen_types), false);
				}
			}
			syn::Fields::Unit => {},
		}
		write!(w, ") -> {} {{\n\t", struct_name).unwrap();
		match s_fields {
			syn::Fields::Named(fields) => {
				for field in fields.named.iter() {
					let field_ident = format_ident!("{}_arg", field.ident.as_ref().unwrap());
					if types.write_from_c_conversion_new_var(w, &field_ident, &field.ty, Some(gen_types)) {
						write!(w, "\n\t").unwrap();
					}
				}
			},
			syn::Fields::Unnamed(fields) => {
				for (idx, field) in fields.unnamed.iter().enumerate() {
					let field_ident = format_ident!("{}_arg", ('a' as u8 + idx as u8) as char);
					if types.write_from_c_conversion_new_var(w, &field_ident, &field.ty, Some(gen_types)) {
						write!(w, "\n\t").unwrap();
					}
				}
			},
			syn::Fields::Unit => {},
		}
		write!(w, "{} {{ inner: ObjOps::heap_alloc(", struct_name).unwrap();
		match s_fields {
			syn::Fields::Named(fields) => {
				writeln!(w, "native{} {{", native_ident).unwrap();
				for field in fields.named.iter() {
					write!(w, "\t\t{}: ", field.ident.as_ref().unwrap()).unwrap();
					types.write_from_c_conversion_prefix(w, &field.ty, Some(gen_types));
					write!(w, "{}_arg", field.ident.as_ref().unwrap()).unwrap();
					types.write_from_c_conversion_suffix(w, &field.ty, Some(gen_types));
					writeln!(w, ",").unwrap();
				}
				write!(w, "\t}}").unwrap();
			},
			syn::Fields::Unnamed(fields) => {
				writeln!(w, "{} (", types.maybe_resolve_ident(native_ident).unwrap()).unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					write!(w, "\t\t").unwrap();
					types.write_from_c_conversion_prefix(w, &field.ty, Some(gen_types));
					write!(w, "{}_arg", ('a' as u8 + idx as u8) as char).unwrap();
					types.write_from_c_conversion_suffix(w, &field.ty, Some(gen_types));
					writeln!(w, ",").unwrap();
				}
				write!(w, "\t)").unwrap();
			},
			syn::Fields::Unit => write!(w, "{}::{} {{}}", types.module_path, struct_name).unwrap(),
		}
		writeln!(w, "), is_owned: true }}\n}}").unwrap();
	}
}

/// Prints a relevant conversion for impl *
///
/// For simple impl Struct {}s, this just outputs the wrapper functions as Struct_fn_name() { .. }.
///
/// For impl Trait for Struct{}s, this non-exported generates wrapper functions as
/// Trait_Struct_fn_name and a Struct_as_Trait(&struct) -> Trait function which returns a populated
/// Trait struct containing a pointer to the passed struct's inner field and the wrapper functions.
///
/// A few non-crate Traits are hard-coded including Default.
fn writeln_impl<W: std::io::Write>(w: &mut W, w_uses: &mut HashSet<String, NonRandomHash>, i: &syn::ItemImpl, types: &mut TypeResolver) {
	match export_status(&i.attrs) {
		ExportStatus::Export => {},
		ExportStatus::NoExport|ExportStatus::TestOnly => return,
		ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
	}

	if let syn::Type::Tuple(_) = &*i.self_ty {
		if types.understood_c_type(&*i.self_ty, None) {
			let mut gen_types = GenericTypes::new(None);
			if !gen_types.learn_generics(&i.generics, types) {
				eprintln!("Not implementing anything for `impl (..)` due to not understood generics");
				return;
			}

			if i.defaultness.is_some() || i.unsafety.is_some() { unimplemented!(); }
			if let Some(trait_path) = i.trait_.as_ref() {
				if trait_path.0.is_some() { unimplemented!(); }
				if types.understood_c_path(&trait_path.1) {
					eprintln!("Not implementing anything for `impl Trait for (..)` - we only support manual defines");
					return;
				} else {
					// Just do a manual implementation:
					maybe_convert_trait_impl(w, &trait_path.1, &*i.self_ty, types, &gen_types);
				}
			} else {
				eprintln!("Not implementing anything for plain `impl (..)` block - we only support `impl Trait for (..)` blocks");
				return;
			}
		}
		return;
	}
	if let &syn::Type::Path(ref p) = &*i.self_ty {
		if p.qself.is_some() { unimplemented!(); }
		let ident = &p.path.segments.last().unwrap().ident;
		if let Some(resolved_path) = types.maybe_resolve_path(&p.path, None) {
			if types.crate_types.opaques.contains_key(&resolved_path) || types.crate_types.mirrored_enums.contains_key(&resolved_path) ||
				// At least for core::infallible::Infallible we need to support mapping an
				// out-of-crate trait implementation.
				(types.understood_c_path(&p.path) && first_seg_is_stdlib(resolved_path.split("::").next().unwrap())) {
				if !types.understood_c_path(&p.path) {
					eprintln!("Not implementing anything for impl {} as the type is not understood (probably C-not exported)", ident);
					return;
				}

				let mut gen_types = GenericTypes::new(Some(resolved_path.clone()));
				if !gen_types.learn_generics(&i.generics, types) {
					// Generic structs whose parameters are not understood are exported via
					// their aliases (eg PaymentForwardNode = ForwardNode<ForwardTlvs>), so
					// instantiate the impl for each of those instead
					if types.crate_types.reverse_alias_map.contains_key(&resolved_path) {
						create_alias_for_impl(resolved_path.clone(), i, types, move |aliased_impl, types| writeln_impl(w, w_uses, &aliased_impl, types));
					} else {
						eprintln!("Not implementing anything for impl {} due to not understood generics", ident);
					}
					return;
				}

				// Impl blocks written against a specialization of a generic struct which is not
				// the instantiation we map the struct at (eg `impl<..> LiquidityManagerSync<ES,
				// NS, CM, KS, DefaultTimeProvider, T>`, where we instantiate the last-but-one
				// parameter with the TimeProvider trait struct) do not exist on the type we map
				if let Some(specialization) = impl_specialization_mismatch(i, &resolved_path, types) {
					eprintln!("Not implementing anything for impl {} as it is only implemented for {}, which is not the instantiation we map", ident, specialization);
					return;
				}

				if i.defaultness.is_some() || i.unsafety.is_some() { unimplemented!(); }
				if let Some(trait_path) = i.trait_.as_ref() {
					if trait_path.0.is_some() { unimplemented!(); }
					let full_trait_path_opt = types.maybe_resolve_path(&trait_path.1, None);
					let trait_obj_opt = full_trait_path_opt.as_ref().and_then(|path| types.crate_types.traits.get(path));
					if types.understood_c_path(&trait_path.1) && trait_obj_opt.is_some() {
						let full_trait_path = full_trait_path_opt.unwrap();
						let trait_obj = *trait_obj_opt.unwrap();
						let trait_context_resolver = get_module_type_resolver!(full_trait_path, types.crate_types);

						let supertrait_name;
						let supertrait_resolver;
						walk_supertraits!(trait_obj, Some(&trait_context_resolver), (
							(s, _i, _) => {
								if let Some(supertrait) = types.crate_types.traits.get(s) {
									supertrait_name = s.to_string();
									supertrait_resolver = get_module_type_resolver!(supertrait_name, types.crate_types);
									gen_types.learn_associated_types(&supertrait, &supertrait_resolver);
									break;
								}
							}
						) );
						// We learn the associated types maping from the original trait object.
						// That's great, except that they are unresolved idents, so if we learn
						// mappings from a trai defined in a different file, we may mis-resolve or
						// fail to resolve the mapped types. Thus, we have to construct a new
						// resolver for the module that the trait was defined in here first.
						let mut trait_resolver = get_module_type_resolver!(full_trait_path, types.crate_types);
						gen_types.learn_associated_types(trait_obj, &trait_resolver);
						let mut impl_associated_types = HashMap::new();
						for item in i.items.iter() {
							match item {
								syn::ImplItem::Type(t) => {
									if let syn::Type::Path(p) = &t.ty {
										if let Some(id) = single_ident_generic_path_to_ident(&p.path) {
											impl_associated_types.insert(&t.ident, id);
										}
									}
								},
								_ => {},
							}
						}

						let export = export_status(&trait_obj.attrs);
						match export {
							ExportStatus::Export|ExportStatus::NotImplementable => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => return,
						}

						// For cases where we have a concrete native object which implements a
						// trait and need to return the C-mapped version of the trait, provide a
						// From<> implementation which does all the work to ensure free is handled
						// properly. This way we can call this method from deep in the
						// type-conversion logic without actually knowing the concrete native type.
						if !resolved_path.starts_with(types.module_path) {
							if !first_seg_is_stdlib(resolved_path.split("::").next().unwrap()) {
								w_uses.insert(format!("use crate::{}::native{} as native{};", resolved_path.rsplitn(2, "::").skip(1).next().unwrap(), ident, ident));
								w_uses.insert(format!("use crate::{};", resolved_path));
								w_uses.insert(format!("use crate::{}_free_void;", resolved_path));
							} else {
								w_uses.insert(format!("use {} as native{};", resolved_path, ident));
							}
						}
						writeln!(w, "impl From<native{}> for crate::{} {{", ident, full_trait_path).unwrap();
						writeln!(w, "\tfn from(obj: native{}) -> Self {{", ident).unwrap();
						if is_type_unconstructable(&resolved_path) {
							writeln!(w, "\t\tunreachable!();").unwrap();
						} else {
							types.write_to_c_conversion_new_var(w, &format_ident!("obj"), &*i.self_ty, Some(&gen_types), false);
							write!(w, "\t\tlet rust_obj = ").unwrap();
							types.write_to_c_conversion_inline_prefix(w, &*i.self_ty, Some(&gen_types), false);
							write!(w, "obj").unwrap();
							types.write_to_c_conversion_inline_suffix(w, &*i.self_ty, Some(&gen_types), false);
							writeln!(w, ";\n\t\tlet mut ret = {}_as_{}(&rust_obj);", ident, trait_obj.ident).unwrap();
							writeln!(w, "\t\t// We want to free rust_obj when ret gets drop()'d, not rust_obj, so forget it and set ret's free() fn").unwrap();
							writeln!(w, "\t\tcore::mem::forget(rust_obj);").unwrap();
							writeln!(w, "\t\tret.free = Some({}_free_void);", ident).unwrap();
							writeln!(w, "\t\tret").unwrap();
						}
						writeln!(w, "\t}}\n}}").unwrap();
						if is_type_unconstructable(&resolved_path) {
							// We don't bother with Struct_as_Trait conversion for types which must
							// never be instantiated, so just return early.
							return;
						}

						writeln!(w, "/// Constructs a new {} which calls the relevant methods on this_arg.", trait_obj.ident).unwrap();
						writeln!(w, "/// This copies the `inner` pointer in this_arg and thus the returned {} must be freed before this_arg is", trait_obj.ident).unwrap();
						write!(w, "#[no_mangle]\npub extern \"C\" fn {}_as_{}(this_arg: &{}) -> crate::{} {{\n", ident, trait_obj.ident, ident, full_trait_path).unwrap();
						writeln!(w, "\tcrate::{} {{", full_trait_path).unwrap();
						if types.c_type_has_inner_from_path(&resolved_path) {
							writeln!(w, "\t\tthis_arg: unsafe {{ ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void }},").unwrap();
						} else {
							writeln!(w, "\t\tthis_arg: unsafe {{ ObjOps::untweak_ptr(this_arg as *const {} as *mut {}) as *mut c_void }},", ident, ident).unwrap();
						}
						writeln!(w, "\t\tfree: None,").unwrap();

						macro_rules! write_meth {
							($m: expr, $trait: expr, $indent: expr) => {
								let trait_method = $trait.items.iter().filter_map(|item| {
									if let syn::TraitItem::Method(t_m) = item { Some(t_m) } else { None }
								}).find(|trait_meth| trait_meth.sig.ident == $m.sig.ident).unwrap();
								match export_status(&trait_method.attrs) {
									ExportStatus::Export => {},
									ExportStatus::NoExport => {
										write!(w, "{}\t\t//XXX: Need to export {}\n", $indent, $m.sig.ident).unwrap();
										continue;
									},
									ExportStatus::TestOnly => continue,
									ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
								}

								let mut printed = false;
								if let syn::ReturnType::Type(_, rtype) = &$m.sig.output {
									if let syn::Type::Reference(r) = &**rtype {
										write!(w, "\n\t\t{}{}: ", $indent, $m.sig.ident).unwrap();
										types.write_empty_rust_val(Some(&gen_types), w, &*r.elem);
										writeln!(w, ".into(),\n{}\t\tset_{}: Some({}_{}_set_{}),", $indent, $m.sig.ident, ident, $trait.ident, $m.sig.ident).unwrap();
										printed = true;
									}
								}
								if !printed {
									write!(w, "{}\t\t{}: {}_{}_{},\n", $indent, $m.sig.ident, ident, $trait.ident, $m.sig.ident).unwrap();
								}
							}
						}
						for item in trait_obj.items.iter() {
							match item {
								syn::TraitItem::Method(m) => {
									write_meth!(m, trait_obj, "");
								},
								_ => {},
							}
						}
						let mut requires_clone = false;
						walk_supertraits!(trait_obj, Some(&trait_context_resolver), (
							("Clone", _, _) => {
								// (The trait struct borrows the object, so a non-clonable
								// object's clones simply share that borrow)
								if types.is_clonable(&format!("crate::{}", resolved_path)) {
									requires_clone = true;
									writeln!(w, "\t\tcloned: Some({}_{}_cloned),", trait_obj.ident, ident).unwrap();
								} else {
									writeln!(w, "\t\tcloned: None,").unwrap();
								}
							},
							("Sync", _, _) => {}, ("Send", _, _) => {},
							("std::marker::Sync", _, _) => {}, ("std::marker::Send", _, _) => {},
							("core::fmt::Debug", _, _) => {
								writeln!(w, "\t\tdebug_str: {}_debug_str_void,", ident).unwrap();
							},
							(s, t, _) => {
								if let Some(supertrait_obj) = types.crate_types.traits.get(s) {
									macro_rules! write_impl_fields {
										($s: expr, $supertrait_obj: expr, $t: expr, $pfx: expr, $resolver: expr) => {
											writeln!(w, "{}\t{}: crate::{} {{", $pfx, $t, $s).unwrap();
											writeln!(w, "{}\t\tthis_arg: unsafe {{ ObjOps::untweak_ptr((*this_arg).inner) as *mut c_void }},", $pfx).unwrap();
											writeln!(w, "{}\t\tfree: None,", $pfx).unwrap();
											for item in $supertrait_obj.items.iter() {
												match item {
													syn::TraitItem::Method(m) => {
														write_meth!(m, $supertrait_obj, $pfx);
													},
													_ => {},
												}
											}
										walk_supertraits!($supertrait_obj, Some(&$resolver), (
											("Clone", _, _) => {
												if types.is_clonable(&format!("crate::{}", resolved_path)) {
													writeln!(w, "{}\tcloned: Some({}_{}_cloned),", $pfx, $supertrait_obj.ident, ident).unwrap();
												} else {
													writeln!(w, "{}\tcloned: None,", $pfx).unwrap();
												}
											},
											(_, _, _) => {}
										) );
										}
									}
									write_impl_fields!(s, supertrait_obj, t, "\t", types);

									let resolver = get_module_type_resolver!(s, types.crate_types);
									walk_supertraits!(supertrait_obj, Some(&resolver), (
										(s, t, _) => {
											if let Some(supertrait_obj) = types.crate_types.traits.get(s) {
												write_impl_fields!(s, supertrait_obj, t, "\t\t", resolver);
												write!(w, "\t\t\t}},\n").unwrap();
											}
										}
									) );
									write!(w, "\t\t}},\n").unwrap();
								} else {
									write_trait_impl_field_assign(w, s, ident);
								}
							}
						) );
						writeln!(w, "\t}}\n}}\n").unwrap();

						macro_rules! impl_meth {
							($m: expr, $trait_meth: expr, $trait_path: expr, $trait: expr, $indent: expr, $types: expr) => {
								let trait_method = $trait.items.iter().filter_map(|item| {
									if let syn::TraitItem::Method(t_m) = item { Some(t_m) } else { None }
								}).find(|trait_meth| trait_meth.sig.ident == $m.sig.ident).unwrap();
								match export_status(&trait_method.attrs) {
									ExportStatus::Export => {},
									ExportStatus::NoExport|ExportStatus::TestOnly => continue,
									ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
								}

								if let syn::ReturnType::Type(_, _) = &$m.sig.output {
									writeln!(w, "#[must_use]").unwrap();
								}
								write!(w, "extern \"C\" fn {}_{}_{}(", ident, $trait.ident, $m.sig.ident).unwrap();
								let mut impl_meth_gen_types = gen_types.push_ctx();
								assert!(impl_meth_gen_types.learn_generics(&$m.sig.generics, $types));
								// (We write the trait's declaration of the method, whose generic
								// parameters the impl is free to name differently, eg
								// LiquidityManager's `read<RD: LengthLimitedRead>` for
								// CustomMessageReader's `read<R: LengthLimitedRead>`)
								let mut meth_gen_types = impl_meth_gen_types.push_ctx();
								assert!(meth_gen_types.learn_generics(&$trait_meth.sig.generics, &trait_resolver));
								let mut uncallable_function = false;
								for inp in $m.sig.inputs.iter() {
									match inp {
										syn::FnArg::Typed(arg) => {
											if $types.skip_arg(&*arg.ty, Some(&meth_gen_types)) { continue; }
											let mut c_type = Vec::new();
											$types.write_c_type(&mut c_type, &*arg.ty, Some(&meth_gen_types), false);
											if is_type_unconstructable(&String::from_utf8(c_type).unwrap()) {
												uncallable_function = true;
											}
										}
										_ => {}
									}
								}
								write_method_params(w, &$trait_meth.sig, "c_void", &mut trait_resolver, Some(&meth_gen_types), true, true, false);
								write!(w, " {{\n\t").unwrap();
								if uncallable_function {
									write!(w, "unreachable!();").unwrap();
								} else {
									// Arguments of an associated type are taken as the trait struct
									// of the trait bounding it, while the native impl takes its own
									// concrete type (eg LiquidityManagerSync's CustomMessage =
									// RawLSPSMessage, taken as a `Type`). As there is no way to
									// downcast a trait struct, the concrete type is read back from
									// the trait struct's serialization. An object which does not
									// serialize as the concrete type is not one the native impl
									// handed out or accepts, which is a bug in the calling code.
									for inp in $trait_meth.sig.inputs.iter() {
										let arg = if let syn::FnArg::Typed(arg) = inp { arg } else { continue; };
										let assoc_ident = match first_seg_self(&*arg.ty) {
											Some(mut remaining) => match get_single_remaining_path_seg(&mut remaining) { Some(id) => id, None => continue },
											None => continue,
										};
										// (The associated type may be bound by the type's impl of a
										// supertrait, eg CustomMessageReader for CustomMessageHandler)
										let binding = impl_associated_types.get(assoc_ident).cloned()
											.or_else(|| impl_assoc_binding(&i.self_ty, assoc_ident, $types));
										let concrete = match binding.and_then(|id| $types.maybe_resolve_ident(id)) {
											Some(concrete) if $types.crate_types.opaques.contains_key(&concrete) => concrete,
											_ => continue,
										};
										let arg_ident = if let syn::Pat::Ident(id) = &*arg.pat { &id.ident } else { unimplemented!() };
										let readable = $types.crate_types.trait_impls.get(&concrete).map(|impls| impls.iter().any(|t|
											t == "lightning::util::ser::Readable" || t == "lightning::util::ser::LengthReadable")).unwrap_or(false);
										assert!(readable, "{} is taken as a trait struct by {}::{} but cannot be read back from one", concrete, $trait_path, $m.sig.ident);
										write!(w, "let mut {} = <{} as lightning::util::ser::LengthReadable>::read_from_fixed_length_buffer(&mut &lightning::util::ser::Writeable::encode(&{})[..]).expect(\"The passed object was not a {}\");\n\t",
											arg_ident, concrete, arg_ident, concrete.rsplitn(2, "::").next().unwrap()).unwrap();
									}
									write_method_var_decl_body(w, &$trait_meth.sig, "", &mut trait_resolver, Some(&meth_gen_types), false);
									let mut takes_self = false;
									for inp in $m.sig.inputs.iter() {
										match inp {
											syn::FnArg::Receiver(_) => {
												takes_self = true;
												break;
											},
											syn::FnArg::Typed(ty) => {
												if let syn::Pat::Ident(id) = &*ty.pat {
													if format!("{}", id.ident) == "self" {
														takes_self = true;
														break;
													}
												}
											}
										}
									}

									let mut t_gen_args_vec = Vec::new();
									maybe_write_type_non_lifetime_generics(&mut t_gen_args_vec, &$trait.generics, &trait_resolver);
									let t_gen_args = String::from_utf8(t_gen_args_vec).unwrap();
									if takes_self {
										write!(w, "<native{} as {}{}>::{}(unsafe {{ &mut *(this_arg as *mut native{}) }}, ", ident, $trait_path, t_gen_args, $m.sig.ident, ident).unwrap();
									} else {
										write!(w, "<native{} as {}{}>::{}(", ident, $trait_path, t_gen_args, $m.sig.ident).unwrap();
									}

									let mut real_type = "".to_string();
									match &$m.sig.output {
										syn::ReturnType::Type(_, rtype) => {
											if let Some(mut remaining_path) = first_seg_self(&*rtype) {
												if let Some(associated_seg) = get_single_remaining_path_seg(&mut remaining_path) {
													real_type = format!("{}", impl_associated_types.get(associated_seg).unwrap());
												}
											}
										},
										_ => {},
									}
									write_method_call_params(w, &$trait_meth.sig, "", &mut trait_resolver, Some(&meth_gen_types), &real_type, false, "");
								}
								write!(w, "\n}}\n").unwrap();
								if let syn::ReturnType::Type(_, rtype) = &$m.sig.output {
									if let syn::Type::Reference(r) = &**rtype {
										assert_eq!($m.sig.inputs.len(), 1); // Must only take self
										writeln!(w, "extern \"C\" fn {}_{}_set_{}(trait_self_arg: &crate::{}) {{", ident, $trait.ident, $m.sig.ident, $trait_path).unwrap();
										writeln!(w, "\t// This is a bit race-y in the general case, but for our specific use-cases today, we're safe").unwrap();
										writeln!(w, "\t// Specifically, we must ensure that the first time we're called it can never be in parallel").unwrap();
										write!(w, "\tif ").unwrap();
										$types.write_empty_rust_val_check(Some(&meth_gen_types), w, &*r.elem, &format!("unsafe {{ &*trait_self_arg.{}.get() }}", $m.sig.ident));
										writeln!(w, " {{").unwrap();
										writeln!(w, "\t\t*unsafe {{ &mut *(&*(trait_self_arg as *const crate::{})).{}.get() }} = {}_{}_{}(trait_self_arg.this_arg).into();", $trait_path, $m.sig.ident, ident, $trait.ident, $m.sig.ident).unwrap();
										writeln!(w, "\t}}").unwrap();
										writeln!(w, "}}").unwrap();
									}
								}
							}
						}

						'impl_item_loop: for trait_item in trait_obj.items.iter() {
							match trait_item {
								syn::TraitItem::Method(meth) => {
									for item in i.items.iter() {
										match item {
											syn::ImplItem::Method(m) => {
												if meth.sig.ident == m.sig.ident {
													impl_meth!(m, meth, full_trait_path, trait_obj, "", types);
													continue 'impl_item_loop;
												}
											},
											syn::ImplItem::Type(_) => {},
											_ => unimplemented!(),
										}
									}
									assert!(meth.default.is_some());
									let old_gen_types = gen_types;
									gen_types = GenericTypes::new(Some(resolved_path.clone()));
									impl_meth!(meth, meth, full_trait_path, trait_obj, "", &mut trait_resolver);
									gen_types = old_gen_types;
								},
								_ => {},
							}
						}
						if requires_clone {
							writeln!(w, "extern \"C\" fn {}_{}_cloned(new_obj: &mut crate::{}) {{", trait_obj.ident, ident, full_trait_path).unwrap();
							writeln!(w, "\tnew_obj.this_arg = {}_clone_void(new_obj.this_arg);", ident).unwrap();
							writeln!(w, "\tnew_obj.free = Some({}_free_void);", ident).unwrap();

							fn seek_supertraits<W: std::io::Write>(w: &mut W, pfx: &str, tr: &syn::ItemTrait, types: &TypeResolver) {
								walk_supertraits!(tr, Some(types), (
									(s, t, _) => {
										if types.crate_types.traits.get(s).is_some() {
											assert!(!types.is_clonable(s)); // We don't currently support cloning with a clonable supertrait
											writeln!(w, "\tnew_obj.{}{}.this_arg = new_obj.this_arg;", pfx, t).unwrap();
											writeln!(w, "\tnew_obj.{}{}.free = None;", pfx, t).unwrap();
											let tr = types.crate_types.traits.get(s).unwrap();
											let resolver = get_module_type_resolver!(s, types.crate_types);
											seek_supertraits(w, &format!("{}.", t), tr, &resolver);
										}
									}
								) );
							}
							seek_supertraits(w, "", trait_obj, types);
							writeln!(w, "}}").unwrap();
						}
						write!(w, "\n").unwrap();
						return;
					}
					if is_type_unconstructable(&resolved_path) {
						// Don't bother exposing trait implementations for objects which cannot be
						// instantiated.
						return;
					}
					if path_matches_ignoring_generics(&trait_path.1, &["From"]) {
						let from_ty;
						if let syn::PathArguments::AngleBracketed(args) = &trait_path.1.segments.last().unwrap().arguments {
							assert_eq!(args.args.len(), 1);
							if let syn::GenericArgument::Type(ref ty) = &args.args[0] {
								from_ty = ty;
							} else {
								panic!("From needs arguments?");
							}
						} else {
							panic!("From needs arguments?");
						}
						let to_std = resolved_path.starts_with("core::") || resolved_path.starts_with("std::");
						if !to_std && types.understood_c_type(&from_ty, Some(&gen_types)) {
							if let syn::Type::Path(from_path) = &from_ty {
								let mut from_resolved_bytes = Vec::new();
								types.write_c_type(&mut from_resolved_bytes, from_ty, Some(&gen_types), true);
								let from_resolved = String::from_utf8(from_resolved_bytes).unwrap();
								let from_ty_ident = from_resolved.rsplit("::").next().unwrap();
								writeln!(w, "#[no_mangle]").unwrap();
								writeln!(w, "/// Build a {ident} from a {from_ty_ident}").unwrap();
								writeln!(w, "pub extern \"C\" fn {ident}_from_{from_ty_ident}(f: {from_resolved}) -> crate::{resolved_path} {{").unwrap();
								write!(w, "\tlet from_obj = ").unwrap();
								types.write_from_c_conversion_prefix(w, from_ty, Some(&gen_types));
								write!(w, "f").unwrap();
								types.write_from_c_conversion_suffix(w, from_ty, Some(&gen_types));
								write!(w, ";\n\t").unwrap();
								types.write_to_c_conversion_inline_prefix(w, &*i.self_ty, Some(&gen_types), true);
								write!(w, "({resolved_path}::from(from_obj))").unwrap();
								types.write_to_c_conversion_inline_suffix(w, &*i.self_ty, Some(&gen_types), true);
								writeln!(w, "\n}}").unwrap();
							} else { panic!("wat {:?}", from_ty); }
						}
					} else if path_matches_nongeneric(&trait_path.1, &["Default"]) {
						writeln!(w, "/// Creates a \"default\" {}. See struct and individual field documentaiton for details on which values are used.", ident).unwrap();
						write!(w, "#[must_use]\n#[no_mangle]\npub extern \"C\" fn {}_default() -> {} {{\n", ident, ident).unwrap();
						write!(w, "\t{} {{ inner: ObjOps::heap_alloc(Default::default()), is_owned: true }}\n", ident).unwrap();
						write!(w, "}}\n").unwrap();
					} else if full_trait_path_opt.as_ref().map(|s| s.as_str()) == Some("core::cmp::PartialEq") {
					} else if full_trait_path_opt.as_ref().map(|s| s.as_str()) == Some("core::cmp::Eq") {
						writeln!(w, "/// Checks if two {}s contain equal inner contents.", ident).unwrap();
						writeln!(w, "/// This ignores pointers and is_owned flags and looks at the values in fields.").unwrap();
						if types.c_type_has_inner_from_path(&resolved_path) {
							writeln!(w, "/// Two objects with NULL inner values will be considered \"equal\" here.").unwrap();
						}
						write!(w, "#[no_mangle]\npub extern \"C\" fn {}_eq(a: &{}, b: &{}) -> bool {{\n", ident, ident, ident).unwrap();
						if types.c_type_has_inner_from_path(&resolved_path) {
							write!(w, "\tif a.inner == b.inner {{ return true; }}\n").unwrap();
							write!(w, "\tif a.inner.is_null() || b.inner.is_null() {{ return false; }}\n").unwrap();
						}

						let path = &p.path;
						let ref_type: syn::Type = syn::parse_quote!(&#path);
						assert!(!types.write_to_c_conversion_new_var(w, &format_ident!("a"), &*i.self_ty, Some(&gen_types), false), "We don't support new var conversions when comparing equality");

						write!(w, "\tif ").unwrap();
						types.write_from_c_conversion_prefix(w, &ref_type, Some(&gen_types));
						write!(w, "a").unwrap();
						types.write_from_c_conversion_suffix(w, &ref_type, Some(&gen_types));
						write!(w, " == ").unwrap();
						types.write_from_c_conversion_prefix(w, &ref_type, Some(&gen_types));
						write!(w, "b").unwrap();
						types.write_from_c_conversion_suffix(w, &ref_type, Some(&gen_types));

						writeln!(w, " {{ true }} else {{ false }}\n}}").unwrap();
					} else if full_trait_path_opt.as_ref().map(|s| s.as_str()) == Some("core::hash::Hash") {
						writeln!(w, "/// Generates a non-cryptographic 64-bit hash of the {}.", ident).unwrap();
						write!(w, "#[no_mangle]\npub extern \"C\" fn {}_hash(o: &{}) -> u64 {{\n", ident, ident).unwrap();
						if types.c_type_has_inner_from_path(&resolved_path) {
							write!(w, "\tif o.inner.is_null() {{ return 0; }}\n").unwrap();
						}

						let path = &p.path;
						let ref_type: syn::Type = syn::parse_quote!(&#path);
						assert!(!types.write_to_c_conversion_new_var(w, &format_ident!("a"), &*i.self_ty, Some(&gen_types), false), "We don't support new var conversions when comparing equality");

						writeln!(w, "\t// Note that we'd love to use alloc::collections::hash_map::DefaultHasher but it's not in core").unwrap();
						writeln!(w, "\t#[allow(deprecated)]").unwrap();
						writeln!(w, "\tlet mut hasher = core::hash::SipHasher::new();").unwrap();
						write!(w, "\tcore::hash::Hash::hash(").unwrap();
						types.write_from_c_conversion_prefix(w, &ref_type, Some(&gen_types));
						write!(w, "o").unwrap();
						types.write_from_c_conversion_suffix(w, &ref_type, Some(&gen_types));
						writeln!(w, ", &mut hasher);").unwrap();
						writeln!(w, "\tcore::hash::Hasher::finish(&hasher)\n}}").unwrap();
					} else if (full_trait_path_opt.as_ref().map(|s| s.as_str()) == Some("core::clone::Clone") || path_matches_nongeneric(&trait_path.1, &["Clone"])) &&
					types.c_type_has_inner_from_path(&resolved_path) {
						writeln!(w, "impl Clone for {} {{", ident).unwrap();
						writeln!(w, "\tfn clone(&self) -> Self {{").unwrap();
						writeln!(w, "\t\tSelf {{").unwrap();
						writeln!(w, "\t\t\tinner: if <*mut native{}>::is_null(self.inner) {{ core::ptr::null_mut() }} else {{", ident).unwrap();
						writeln!(w, "\t\t\t\tObjOps::heap_alloc(Clone::clone(unsafe {{ &*ObjOps::untweak_ptr(self.inner) }})) }},").unwrap();
						writeln!(w, "\t\t\tis_owned: true,").unwrap();
						writeln!(w, "\t\t}}\n\t}}\n}}").unwrap();
						writeln!(w, "#[allow(unused)]").unwrap();
						writeln!(w, "/// Used only if an object of this type is returned as a trait impl by a method").unwrap();
						writeln!(w, "pub(crate) extern \"C\" fn {}_clone_void(this_ptr: *const c_void) -> *mut c_void {{", ident).unwrap();
						writeln!(w, "\tBox::into_raw(Box::new(Clone::clone(unsafe {{ &*(this_ptr as *const native{}) }}))) as *mut c_void", ident).unwrap();
						writeln!(w, "}}").unwrap();
						writeln!(w, "#[no_mangle]").unwrap();
						writeln!(w, "/// Creates a copy of the {}", ident).unwrap();
						writeln!(w, "pub extern \"C\" fn {}_clone(orig: &{}) -> {} {{", ident, ident, ident).unwrap();
						writeln!(w, "\tClone::clone(orig)").unwrap();
						writeln!(w, "}}").unwrap();
					} else if path_matches_nongeneric(&trait_path.1, &["FromStr"]) {
						let mut err_opt = None;
						for item in i.items.iter() {
							match item {
								syn::ImplItem::Type(ty) if format!("{}", ty.ident) == "Err" => {
									err_opt = Some(&ty.ty);
								},
								_ => {}
							}
						}
						let err_ty = err_opt.unwrap();
						if let Some(container) = types.get_c_mangled_container_type(vec![&*i.self_ty, &err_ty], Some(&gen_types), "Result") {
							writeln!(w, "#[no_mangle]").unwrap();
							writeln!(w, "/// Read a {} object from a string", ident).unwrap();
							writeln!(w, "pub extern \"C\" fn {}_from_str(s: crate::c_types::Str) -> {} {{", ident, container).unwrap();
							writeln!(w, "\tmatch {}::from_str(s.into_str()) {{", resolved_path).unwrap();

							writeln!(w, "\t\tOk(r) => {{").unwrap();
							let new_var = types.write_to_c_conversion_new_var(w, &format_ident!("r"), &*i.self_ty, Some(&gen_types), false);
							write!(w, "\t\t\tcrate::c_types::CResultTempl::ok(\n\t\t\t\t").unwrap();
							types.write_to_c_conversion_inline_prefix(w, &*i.self_ty, Some(&gen_types), false);
							write!(w, "{}r", if new_var { "local_" } else { "" }).unwrap();
							types.write_to_c_conversion_inline_suffix(w, &*i.self_ty, Some(&gen_types), false);
							writeln!(w, "\n\t\t\t)\n\t\t}},").unwrap();

							writeln!(w, "\t\tErr(e) => {{").unwrap();
							let new_var = types.write_to_c_conversion_new_var(w, &format_ident!("e"), &err_ty, Some(&gen_types), false);
							write!(w, "\t\t\tcrate::c_types::CResultTempl::err(\n\t\t\t\t").unwrap();
							types.write_to_c_conversion_inline_prefix(w, &err_ty, Some(&gen_types), false);
							write!(w, "{}e", if new_var { "local_" } else { "" }).unwrap();
							types.write_to_c_conversion_inline_suffix(w, &err_ty, Some(&gen_types), false);
							writeln!(w, "\n\t\t\t)\n\t\t}},").unwrap();

							writeln!(w, "\t}}.into()\n}}").unwrap();
						}
					} else if full_trait_path_opt.as_ref().map(|s| s.as_str()) == Some("core::fmt::Debug") {
						writeln!(w, "/// Get a string which allows debug introspection of a {} object", ident).unwrap();
						writeln!(w, "pub extern \"C\" fn {}_debug_str_void(o: *const c_void) -> Str {{", ident).unwrap();

						write!(w, "\talloc::format!(\"{{:?}}\", unsafe {{ o as *const crate::{} }}).into()", resolved_path).unwrap();
						writeln!(w, "}}").unwrap();
					} else if full_trait_path_opt.as_ref().map(|s| s.as_str()) == Some("core::fmt::Display") ||
						path_matches_nongeneric(&trait_path.1, &["Display"])
					{
						writeln!(w, "#[no_mangle]").unwrap();
						writeln!(w, "/// Get the string representation of a {} object", ident).unwrap();
						writeln!(w, "pub extern \"C\" fn {}_to_str(o: &crate::{}) -> Str {{", ident, resolved_path).unwrap();

						let self_ty = &i.self_ty;
						let ref_type: syn::Type = syn::parse_quote!(&#self_ty);
						let new_var = types.write_from_c_conversion_new_var(w, &format_ident!("o"), &ref_type, Some(&gen_types));
						write!(w, "\talloc::format!(\"{{}}\", ").unwrap();
						types.write_from_c_conversion_prefix(w, &ref_type, Some(&gen_types));
						write!(w, "{}o", if new_var { "local_" } else { "" }).unwrap();
						types.write_from_c_conversion_suffix(w, &ref_type, Some(&gen_types));
						writeln!(w, ").into()").unwrap();

						writeln!(w, "}}").unwrap();
					} else {
						//XXX: implement for other things like ToString
						// If we have no generics, try a manual implementation:
						maybe_convert_trait_impl(w, &trait_path.1, &*i.self_ty, types, &gen_types);
					}
				} else {
					let is_opaque = types.crate_types.opaques.contains_key(&resolved_path);
					let is_mirrored_enum = types.crate_types.mirrored_enums.contains_key(&resolved_path);
					for item in i.items.iter() {
						match item {
							syn::ImplItem::Method(m) => {
								if let syn::Visibility::Public(_) = m.vis {
									match export_status(&m.attrs) {
										ExportStatus::Export => {},
										ExportStatus::NoExport|ExportStatus::TestOnly => continue,
										ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
									}
									if m.sig.asyncness.is_some() { continue; }
									let mut meth_gen_types = gen_types.push_ctx();
									if !meth_gen_types.learn_generics(&m.sig.generics, types) {
										eprintln!("Skipping {}::{} as its generic parameters are bounded by unmappable traits", ident, m.sig.ident);
										continue;
									}
									if types.sig_mentions_unexportable_generic(&m.sig, Some(&meth_gen_types)) {
										eprintln!("Skipping {}::{} as it mentions an unexportable generic struct", ident, m.sig.ident);
										continue;
									}
									if m.defaultness.is_some() { unimplemented!(); }
									if is_mirrored_enum {
										// Mirrored enums' variant constructors are named after the
										// variants, so same-named accessors (eg PaidBolt12Invoice's
										// bolt12_invoice) cannot be exported - the variants can be
										// matched directly instead.
										let name = format!("{}", m.sig.ident);
										let variant_collision = types.crate_types.mirrored_enums.get(&resolved_path).map(|e|
											e.variants.iter().any(|v| camel_to_snake_case(&format!("{}", v.ident)) == name)).unwrap_or(false);
										if variant_collision {
											eprintln!("Skipping {}::{} as it collides with the variant constructor of the same name", ident, name);
											continue;
										}
										// Methods run on a temporary native value, so returns of
										// lifetime-bound types (eg PrintableString) would dangle
										if ret_holds_lifetime_type(&m.sig.output, types, Some(&meth_gen_types)) {
											eprintln!("Skipping {}::{} as it returns a lifetime-bound type from a temporary", ident, name);
											continue;
										}
									}
									writeln_fn_docs(w, &m.attrs, "", types, Some(&meth_gen_types), m.sig.inputs.iter(), &m.sig.output);
									if let syn::ReturnType::Type(_, _) = &m.sig.output {
										writeln!(w, "#[must_use]").unwrap();
									}
									write!(w, "#[no_mangle]\npub extern \"C\" fn {}_{}(", ident, m.sig.ident).unwrap();
									let ret_type = format!("crate::{}", resolved_path);
									let mut takes_self = false;
									let mut takes_mut_self = false;
									let mut takes_owned_self = false;
									for inp in m.sig.inputs.iter() {
										match inp {
											syn::FnArg::Receiver(r) => {
												takes_self = true;
												if r.mutability.is_some() { takes_mut_self = true; }
												if r.reference.is_none() { takes_owned_self = true; }
												break;
											},
											syn::FnArg::Typed(ty) => {
												if let syn::Pat::Ident(id) = &*ty.pat {
													if format!("{}", id.ident) == "self" {
														takes_self = true;
														if let syn::Type::Reference(r) = &*ty.ty {
															if r.mutability.is_some() { takes_mut_self = true; }
														} else {
															takes_owned_self = true;
															if id.mutability.is_some() { takes_mut_self = true; }
														}
														break;
													}
												}
											}
										}
									}
									// For clonable objects, methods taking `self` by value take a
									// reference instead, cloning the underlying object before calling.
									let clone_owned_self = takes_owned_self && !is_mirrored_enum &&
										types.crate_types.is_clonable(&format!("crate::{}", resolved_path));
									// Methods on mirrored enums run on a temporary native value, so
									// returned references are cloned into owned values. Returned
									// iterators are collected into Vecs.
									let owned_ret = if is_mirrored_enum { owned_ret_sig(&m.sig) } else { None }
										.or_else(|| iter_ret_sig(&m.sig));
									let (sig, ret_suffix): (&syn::Signature, &str) = match &owned_ret {
										Some((owned_sig, suffix)) => (owned_sig, suffix),
										None => (&m.sig, ""),
									};
									write_method_params(w, sig, &ret_type, types, Some(&meth_gen_types), false, true, clone_owned_self);
									write!(w, " {{\n\t").unwrap();
									write_method_var_decl_body(w, sig, "", types, Some(&meth_gen_types), false);
									if !takes_mut_self && !takes_self {
										write!(w, "{}::{}(", resolved_path, m.sig.ident).unwrap();
									} else {
										if is_mirrored_enum {
											write!(w, "this_arg.to_native().{}(", m.sig.ident).unwrap();
										} else if is_opaque {
											if takes_owned_self && clone_owned_self {
												write!(w, "unsafe {{ &*ObjOps::untweak_ptr(this_arg.inner) }}.clone().{}(", m.sig.ident).unwrap();
											} else if takes_owned_self {
												write!(w, "(*unsafe {{ Box::from_raw(this_arg.take_inner()) }}).{}(", m.sig.ident).unwrap();
											} else if takes_mut_self {
												write!(w, "unsafe {{ &mut (*ObjOps::untweak_ptr(this_arg.inner as *mut crate::{}::native{})) }}.{}(", rsplit_once(&resolved_path, "::").unwrap().0, ident, m.sig.ident).unwrap();
											} else {
												write!(w, "unsafe {{ &*ObjOps::untweak_ptr(this_arg.inner) }}.{}(", m.sig.ident).unwrap();
											}
										} else {
											unimplemented!();
										}
									}
									write_method_call_params(w, sig, "", types, Some(&meth_gen_types), &ret_type, false, ret_suffix);
									writeln!(w, "\n}}\n").unwrap();
								}
							},
							_ => {},
						}
					}
				}
			} else if let Some(resolved_path) = types.maybe_resolve_ident(&ident) {
				create_alias_for_impl(resolved_path, i, types, move |aliased_impl, types| writeln_impl(w, w_uses, &aliased_impl, types));
			} else {
				eprintln!("Not implementing anything for {} due to no-resolve (probably the type isn't pub)", ident);
			}
		}
	}
}

/// Finds the (single-ident) type which some trait impl for the given self type, in the module
/// being converted, binds the given associated type to.
fn impl_assoc_binding<'a>(self_ty: &syn::Type, assoc_ident: &syn::Ident, types: &TypeResolver<'_, 'a>) -> Option<&'a syn::Ident> {
	let self_ident = if let syn::Type::Path(p) = self_ty { &p.path.segments.last()?.ident } else { return None; };
	for item in types.crate_types.lib_ast.modules.get(types.module_path)?.items.iter() {
		let other = if let syn::Item::Impl(other) = item { other } else { continue; };
		if other.trait_.is_none() { continue; }
		match &*other.self_ty {
			syn::Type::Path(p) if p.path.segments.last().map(|seg| seg.ident == *self_ident).unwrap_or(false) => {},
			_ => continue,
		}
		for impl_item in other.items.iter() {
			if let syn::ImplItem::Type(t) = impl_item {
				if t.ident != *assoc_ident { continue; }
				if let syn::Type::Path(p) = &t.ty {
					if let Some(id) = single_ident_generic_path_to_ident(&p.path) { return Some(id); }
				}
			}
		}
	}
	None
}

/// Checks whether an impl block on a (directly exported) generic struct is written against a
/// specialization of the struct - ie one of the self type's arguments is a concrete type
/// rather than one of the impl's own generic parameters - other than the one we map the struct
/// at (each parameter instantiated per its bounds, see GenericTypes::learn_generics). Returns
/// the self type as spelled in source if so.
fn impl_specialization_mismatch(i: &syn::ItemImpl, resolved_path: &str, types: &TypeResolver) -> Option<String> {
	use quote::ToTokens;
	let self_p = if let syn::Type::Path(p) = &*i.self_ty { p } else { return None; };
	let self_args: Vec<&syn::Type> = match &self_p.path.segments.last()?.arguments {
		syn::PathArguments::AngleBracketed(args) => args.args.iter()
			.filter_map(|arg| if let syn::GenericArgument::Type(ty) = arg { Some(ty) } else { None }).collect(),
		_ => return None,
	};
	let (_, struct_generics) = types.crate_types.opaques.get(resolved_path)?;
	let struct_params: Vec<&syn::Ident> = struct_generics.params.iter()
		.filter_map(|param| if let syn::GenericParam::Type(tp) = param { Some(&tp.ident) } else { None }).collect();
	if struct_params.len() != self_args.len() { return None; }
	let struct_resolver = get_module_type_resolver!(resolved_path, types.crate_types);
	let mut struct_gen_types = GenericTypes::new(Some(resolved_path.to_owned()));
	if !struct_gen_types.learn_generics(struct_generics, &struct_resolver) { return None; }
	for (arg, param) in self_args.iter().zip(struct_params.iter()) {
		let arg_p = if let syn::Type::Path(arg_p) = arg { arg_p } else { continue; };
		if let Some(id) = arg_p.path.get_ident() {
			if i.generics.params.iter().any(|gp| if let syn::GenericParam::Type(tp) = gp { tp.ident == *id } else { false }) {
				continue;
			}
		}
		let param_path: syn::Path = (*param).clone().into();
		let instantiated = struct_gen_types.maybe_resolve_path(&param_path);
		let concrete = types.maybe_resolve_path(&arg_p.path, None);
		if instantiated.is_some() && concrete.is_some() && instantiated != concrete.as_ref() {
			return Some(i.self_ty.to_token_stream().to_string());
		}
	}
	None
}

fn create_alias_for_impl<F: FnMut(syn::ItemImpl, &mut TypeResolver)>(resolved_path: String, i: &syn::ItemImpl, types: &mut TypeResolver, mut callback: F) {
	if let Some(aliases) = types.crate_types.reverse_alias_map.get(&resolved_path).cloned() {
		let mut gen_types = Some(GenericTypes::new(Some(resolved_path.clone())));
		if !gen_types.as_mut().unwrap().learn_generics(&i.generics, types) {
			gen_types = None;
		}
		let alias_module = rsplit_once(&resolved_path, "::").unwrap().0;

		'alias_impls: for (alias_resolved, arguments) in aliases {
			let mut new_ty_generics = Vec::new();
			let mut new_ty_bounds = Vec::new();
			let mut need_generics = false;

			let alias_resolver_override;
			let alias_resolver = if alias_module != types.module_path {
				alias_resolver_override = ImportResolver::new(types.types.crate_name, &types.crate_types.lib_ast,
					alias_module, &types.crate_types.lib_ast.modules.get(alias_module).unwrap().items);
				&alias_resolver_override
			} else { &types.types };
			let mut where_clause = syn::WhereClause { where_token: syn::Token![where](Span::call_site()),
				predicates: syn::punctuated::Punctuated::new()
			};
			for (idx, gen) in i.generics.params.iter().enumerate() {
				match gen {
					syn::GenericParam::Type(type_param) => {
						'bounds_check: for bound in type_param.bounds.iter() {
							if let syn::TypeParamBound::Trait(trait_bound) = bound {
								// Derivable prelude-trait bounds (eg a derived Clone impl's
								// `F: Clone`) hold for any mappable argument
								if let Some(ident) = single_ident_generic_path_to_ident(&trait_bound.path) {
									match &format!("{}", ident) as &str {
										"Clone"|"Copy"|"Debug"|"PartialEq"|"Eq"|"PartialOrd"|"Ord"|"Hash"|"Default"|"Send"|"Sync"|"Sized" => continue 'bounds_check,
										_ => {},
									}
								}
								if let syn::PathArguments::AngleBracketed(ref t) = &arguments {
									// Impls with parameters beyond the alias' arguments (eg
									// `impl<T, Rhs: Borrow<Self>> BitOrAssign<Rhs> for Features<T>`)
									// cannot be instantiated for the alias
									if idx >= t.args.len() {
										eprintln!("Skipping impl on {} as it has generic parameters beyond the alias' arguments", alias_resolved);
										continue 'alias_impls;
									}
									if let syn::GenericArgument::Type(syn::Type::Path(p)) = &t.args[idx] {
										let generic_bound = types.maybe_resolve_path(&trait_bound.path, None)
											.unwrap_or_else(|| format!("{}::{}", types.module_path, single_ident_generic_path_to_ident(&trait_bound.path).unwrap()));

										if let Some(generic_arg) = alias_resolver.maybe_resolve_path(&p.path, None) {
											new_ty_generics.push((type_param.ident.clone(), syn::Type::Path(p.clone())));
											if let Some(traits_impld) = types.crate_types.trait_impls.get(&generic_arg) {
												for trait_impld in traits_impld {
													if *trait_impld == generic_bound { continue 'bounds_check; }
												}
												eprintln!("struct {}'s generic arg {} didn't match bound {}", alias_resolved, generic_arg, generic_bound);
												continue 'alias_impls;
											} else {
												eprintln!("struct {}'s generic arg {} didn't match bound {}", alias_resolved, generic_arg, generic_bound);
												continue 'alias_impls;
											}
										} else if gen_types.is_some() {
											let resp =  types.maybe_resolve_path(&p.path, gen_types.as_ref());
											if generic_bound == "core::ops::Deref" && resp.is_some() {
												new_ty_bounds.push((type_param.ident.clone(),
													string_path_to_syn_path("core::ops::Deref")));
												let mut bounds = syn::punctuated::Punctuated::new();
												bounds.push(syn::TypeParamBound::Trait(syn::TraitBound {
													paren_token: None,
													modifier: syn::TraitBoundModifier::None,
													lifetimes: None,
													path: string_path_to_syn_path(&types.resolve_path(&p.path, gen_types.as_ref())),
												}));
												let mut path = string_path_to_syn_path(&format!("{}::Target", type_param.ident));
												path.leading_colon = None;
												where_clause.predicates.push(syn::WherePredicate::Type(syn::PredicateType {
													lifetimes: None,
													bounded_ty: syn::Type::Path(syn::TypePath { qself: None, path }),
													colon_token: syn::Token![:](Span::call_site()),
													bounds,
												}));
											} else {
												new_ty_generics.push((type_param.ident.clone(),
													gen_types.as_ref().resolve_type(&syn::Type::Path(p.clone())).clone()));
											}
											need_generics = true;
										} else {
											unimplemented!();
										}
									} else { unimplemented!(); }
								} else { unimplemented!(); }
							} else { unimplemented!(); }
						}
					},
					syn::GenericParam::Lifetime(_) => {},
					syn::GenericParam::Const(_) => unimplemented!(),
				}
			}
			let mut params = syn::punctuated::Punctuated::new();
			let alias = string_path_to_syn_path(&alias_resolved);
			let real_aliased =
				if need_generics {
					let alias_generics = types.crate_types.opaques.get(&alias_resolved).unwrap().1;

					// If we need generics on the alias, create impl generic bounds...
					assert_eq!(new_ty_generics.len() + new_ty_bounds.len(), i.generics.params.len());
					let mut args = syn::punctuated::Punctuated::new();
					for (ident, param) in new_ty_generics.drain(..) {
						// TODO: We blindly assume that generics in the type alias and
						// the aliased type have the same names, which we really shouldn't.
						if alias_generics.params.iter().any(|generic|
							if let syn::GenericParam::Type(t) = generic { t.ident == ident } else { false })
						{
							args.push(parse_quote!(#ident));
						}
						params.push(syn::GenericParam::Type(syn::TypeParam {
							attrs: Vec::new(),
							ident,
							colon_token: None,
							bounds: syn::punctuated::Punctuated::new(),
							eq_token: Some(syn::token::Eq(Span::call_site())),
							default: Some(param),
						}));
					}
					for (ident, param) in new_ty_bounds.drain(..) {
						// TODO: We blindly assume that generics in the type alias and
						// the aliased type have the same names, which we really shouldn't.
						if alias_generics.params.iter().any(|generic|
							if let syn::GenericParam::Type(t) = generic { t.ident == ident } else { false })
						{
							args.push(parse_quote!(#ident));
						}
						params.push(syn::GenericParam::Type(syn::TypeParam {
							attrs: Vec::new(),
							ident,
							colon_token: Some(syn::token::Colon(Span::call_site())),
							bounds: syn::punctuated::Punctuated::from_iter(
								Some(syn::TypeParamBound::Trait(syn::TraitBound {
									path: param, paren_token: None, lifetimes: None,
									modifier: syn::TraitBoundModifier::None,
								}))
							),
							eq_token: None,
							default: None,
						}));
					}
					// ... and swap the last segment of the impl self_ty to use the generic bounds.
					let mut res = alias.clone();
					res.segments.last_mut().unwrap().arguments = syn::PathArguments::AngleBracketed(syn::AngleBracketedGenericArguments {
						colon2_token: None,
						lt_token: syn::token::Lt(Span::call_site()),
						args,
						gt_token: syn::token::Gt(Span::call_site()),
					});
					res
				} else { alias.clone() };
			callback(syn::ItemImpl {
				attrs: i.attrs.clone(),
				brace_token: syn::token::Brace(Span::call_site()),
				defaultness: None,
				generics: syn::Generics {
					lt_token: None,
					params,
					gt_token: None,
					where_clause: Some(where_clause),
				},
				impl_token: syn::Token![impl](Span::call_site()),
				items: i.items.clone(),
				self_ty: Box::new(syn::Type::Path(syn::TypePath { qself: None, path: real_aliased })),
				trait_: i.trait_.clone(),
				unsafety: None,
			}, types);
		}
	} else {
		eprintln!("Not implementing anything for {} due to it being marked not exported", resolved_path);
	}
}

/// Replaces upper case charachters with underscore followed by lower case except the first
/// charachter and repeated upper case characthers (which are only made lower case).
fn camel_to_snake_case(camel: &str) -> String {
	let mut res = "".to_string();
	let mut last_upper = -1;
	for (idx, c) in camel.chars().enumerate() {
		if c.is_uppercase() {
			if last_upper != idx as isize - 1 { res.push('_'); }
			res.push(c.to_lowercase().next().unwrap());
			last_upper = idx as isize;
		} else {
			res.push(c);
		}
	}
	res
}


/// Print a mapping of an enum. If all of the enum's fields are C-mapped in some form (or the enum
/// is unitary), we generate an equivalent enum with all types replaced with their C mapped
/// versions followed by conversion functions which map between the Rust version and the C mapped
/// version.
fn writeln_enum<'a, 'b, W: std::io::Write>(w: &mut W, e: &'a syn::ItemEnum, types: &mut TypeResolver<'b, 'a>, extra_headers: &mut File, cpp_headers: &mut File) {
	match export_status(&e.attrs) {
		ExportStatus::Export => {},
		ExportStatus::NoExport|ExportStatus::TestOnly => return,
		ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
	}

	if is_enum_opaque(e) {
		eprintln!("Skipping enum {} as it contains non-unit fields", e.ident);
		writeln_opaque(w, &e.ident, &format!("{}", e.ident), &e.generics, &e.attrs, types, extra_headers, cpp_headers);
		return;
	}
	if e.variants.is_empty() {
		// (Uninhabited enums, eg the Bolt11Bech32 checksum marker, have no values to map)
		eprintln!("Skipping enum {} as it has no variants", e.ident);
		return;
	}
	writeln_docs(w, &e.attrs, "");

	let mut gen_types = GenericTypes::new(None);
	assert!(gen_types.learn_generics(&e.generics, types));

	let mut needs_free = false;
	let mut constr = Vec::new();
	let mut is_clonable = true;
	// Enums whose fields are all references (eg UnsignedGossipMessage<'a>) are not clonable,
	// but the native enum can still be borrowed from the C one (whose variants hold non-owned
	// pointers), so their conversions out of C borrow rather than clone.
	let mut all_ref_fields = true;
	let lifetimes: Vec<String> = e.generics.params.iter().filter_map(|param|
		if let syn::GenericParam::Lifetime(lt) = param { Some(format!("'{}", lt.lifetime.ident)) } else { None }).collect();

	for var in e.variants.iter() {
		if let syn::Fields::Named(fields) = &var.fields {
			needs_free = true;
			for field in fields.named.iter() {
				if export_status(&field.attrs) == ExportStatus::TestOnly { continue; }
				if let syn::Type::Reference(_) = &field.ty {} else { all_ref_fields = false; }

				let mut ty_checks = Vec::new();
				types.write_c_type(&mut ty_checks, &field.ty, Some(&gen_types), false);
				if !types.is_clonable(&String::from_utf8(ty_checks).unwrap()) {
					is_clonable = false;
				}
			}
		} else if let syn::Fields::Unnamed(fields) = &var.fields {
			for field in fields.unnamed.iter() {
				if let syn::Type::Reference(_) = &field.ty {} else { all_ref_fields = false; }
				let mut ty_checks = Vec::new();
				types.write_c_type(&mut ty_checks, &field.ty, Some(&gen_types), false);
				let ty = String::from_utf8(ty_checks).unwrap();
				if ty != "" && !types.is_clonable(&ty) {
					is_clonable = false;
				}
			}
		}
	}
	let borrows_refs = !is_clonable && all_ref_fields && !lifetimes.is_empty();

	if is_clonable {
		writeln!(w, "#[derive(Clone)]").unwrap();
		types.crate_types.set_clonable(format!("{}::{}", types.module_path, e.ident));
	}
	writeln!(w, "#[must_use]\n#[repr(C)]\npub enum {} {{", e.ident).unwrap();
	for var in e.variants.iter() {
		assert_eq!(export_status(&var.attrs), ExportStatus::Export); // We can't partially-export a mirrored enum
		writeln_docs(w, &var.attrs, "\t");
		write!(w, "\t{}", var.ident).unwrap();
		writeln!(&mut constr, "#[no_mangle]\n/// Utility method to constructs a new {}-variant {}", var.ident, e.ident).unwrap();
		let constr_name = camel_to_snake_case(&format!("{}", var.ident));
		write!(&mut constr, "pub extern \"C\" fn {}_{}(", e.ident, constr_name).unwrap();
		let mut empty_tuple_variant = false;
		if let syn::Fields::Named(fields) = &var.fields {
			needs_free = true;
			writeln!(w, " {{").unwrap();
			for (idx, field) in fields.named.iter().enumerate() {
				if export_status(&field.attrs) == ExportStatus::TestOnly { continue; }
				writeln_field_docs(w, &field.attrs, "\t\t", types, Some(&gen_types), &field.ty);
				write!(w, "\t\t{}: ", field.ident.as_ref().unwrap()).unwrap();
				write!(&mut constr, "{}{}: ", if idx != 0 { ", " } else { "" }, field.ident.as_ref().unwrap()).unwrap();
				types.write_c_type(w, &field.ty, Some(&gen_types), true);
				types.write_c_type(&mut constr, &field.ty, Some(&gen_types), true);
				writeln!(w, ",").unwrap();
			}
			write!(w, "\t}}").unwrap();
		} else if let syn::Fields::Unnamed(fields) = &var.fields {
			if fields.unnamed.len() == 1 {
				let mut empty_check = Vec::new();
				types.write_c_type(&mut empty_check, &fields.unnamed[0].ty, Some(&gen_types), true);
				if empty_check.is_empty() {
					empty_tuple_variant = true;
				}
			}
			if !empty_tuple_variant {
				needs_free = true;
				writeln!(w, "(").unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					if export_status(&field.attrs) == ExportStatus::TestOnly { continue; }
					writeln_field_docs(w, &field.attrs, "\t\t", types, Some(&gen_types), &field.ty);
					write!(w, "\t\t").unwrap();
					types.write_c_type(w, &field.ty, Some(&gen_types), true);

					write!(&mut constr, "{}: ", ('a' as u8 + idx as u8) as char).unwrap();
					types.write_c_type(&mut constr, &field.ty, Some(&gen_types), false);
					if idx != fields.unnamed.len() - 1 {
						writeln!(w, ",").unwrap();
						write!(&mut constr, ",").unwrap();
					}
				}
				write!(w, ")").unwrap();
			}
		}
		write!(&mut constr, ") -> {} {{\n\t{}::{}", e.ident, e.ident, var.ident).unwrap();
		if let syn::Fields::Named(fields) = &var.fields {
			writeln!(&mut constr, " {{").unwrap();
			for field in fields.named.iter() {
				writeln!(&mut constr, "\t\t{},", field.ident.as_ref().unwrap()).unwrap();
			}
			writeln!(&mut constr, "\t}}").unwrap();
		} else if let syn::Fields::Unnamed(fields) = &var.fields {
			if !empty_tuple_variant {
				write!(&mut constr, "(").unwrap();
				for (idx, field) in fields.unnamed.iter().enumerate() {
					let mut ref_c_ty = Vec::new();
					let mut nonref_c_ty = Vec::new();
					types.write_c_type(&mut ref_c_ty, &field.ty, Some(&gen_types), false);
					types.write_c_type(&mut nonref_c_ty, &field.ty, Some(&gen_types), true);

					if ref_c_ty != nonref_c_ty {
						// We blindly assume references in field types are always opaque types, and
						// print out an opaque reference -> owned reference conversion here.
						write!(&mut constr, "{} {{ inner: {}.inner, is_owned: false }}, ", String::from_utf8(nonref_c_ty).unwrap(), ('a' as u8 + idx as u8) as char).unwrap();
					} else {
						write!(&mut constr, "{}, ", ('a' as u8 + idx as u8) as char).unwrap();
					}
				}
				writeln!(&mut constr, ")").unwrap();
			} else {
				writeln!(&mut constr, "").unwrap();
			}
		}
		writeln!(&mut constr, "}}").unwrap();
		writeln!(w, ",").unwrap();
	}
	writeln!(w, "}}\nuse {}::{} as {}Import;", types.module_path, e.ident, e.ident).unwrap();
	write!(w, "pub(crate) type native{} = {}Import", e.ident, e.ident).unwrap();
	maybe_write_generics(w, &e.generics, &syn::PathArguments::None, &types, true);
	writeln!(w, ";\n\nimpl {} {{", e.ident).unwrap();

	// (The native alias fixes any lifetimes to 'static, so enums with lifetimes are matched and
	// constructed through the import, inferring them)
	let native_variant_prefix = if lifetimes.is_empty() { format!("native{}", e.ident) } else { format!("{}Import", e.ident) };
	let c_variant_prefix = format!("{}", e.ident);
	macro_rules! write_conv {
		($fn_sig: expr, $to_c: expr, $ref: expr) => {
			writeln!(w, "\t#[allow(unused)]\n\tpub(crate) fn {} {{", $fn_sig).unwrap();
			if $to_c && $ref {
				writeln!(w, "\t\tlet native = unsafe {{ &*(native as *const _ as *const c_void as *const native{}) }};", e.ident).unwrap();
			}
			writeln!(w, "\t\tmatch {} {{", if $to_c { "native" } else { "self" }).unwrap();
			for var in e.variants.iter() {
				write!(w, "\t\t\t{}::{} ", if $to_c { &native_variant_prefix } else { &c_variant_prefix }, var.ident).unwrap();
				let mut empty_tuple_variant = false;
				if let syn::Fields::Named(fields) = &var.fields {
					write!(w, "{{").unwrap();
					for field in fields.named.iter() {
						if export_status(&field.attrs) == ExportStatus::TestOnly { continue; }
						write!(w, "{}{}, ", if $ref { "ref " } else { "mut " }, field.ident.as_ref().unwrap()).unwrap();
					}
					write!(w, "}} ").unwrap();
				} else if let syn::Fields::Unnamed(fields) = &var.fields {
					if fields.unnamed.len() == 1 {
						let mut empty_check = Vec::new();
						types.write_c_type(&mut empty_check, &fields.unnamed[0].ty, Some(&gen_types), true);
						if empty_check.is_empty() {
							empty_tuple_variant = true;
						}
					}
					if !empty_tuple_variant || $to_c {
						write!(w, "(").unwrap();
						for (idx, field) in fields.unnamed.iter().enumerate() {
							if export_status(&field.attrs) == ExportStatus::TestOnly { continue; }
							write!(w, "{}{}, ", if $ref { "ref " } else { "mut " }, ('a' as u8 + idx as u8) as char).unwrap();
						}
						write!(w, ") ").unwrap();
					}
				}
				write!(w, "=>").unwrap();

				macro_rules! handle_field_a {
					($field: expr, $field_ident: expr) => { {
						if export_status(&$field.attrs) == ExportStatus::TestOnly { continue; }
						// Reference fields are borrowed from the C value (rather than cloned)
						// when converting out of C, and well-known non-`Clone` types are
						// converted into C from the reference rather than cloned first
						let borrow_ref = $ref && !$to_c && if let syn::Type::Reference(_) = &$field.ty { true } else { false };
						let borrow_ref = borrow_ref || ($ref && $to_c && types.is_known_non_clone(&$field.ty, Some(&gen_types)));
						let mut sink = ::std::io::sink();
						let mut out: &mut dyn std::io::Write = if $ref && !borrow_ref { &mut sink } else { w };
						let new_var = if $to_c {
							types.write_to_c_conversion_new_var(&mut out, $field_ident, &$field.ty, Some(&gen_types), true)
						} else {
							types.write_from_c_conversion_new_var(&mut out, $field_ident, &$field.ty, Some(&gen_types))
						};
						if $ref && !borrow_ref {
							write!(w, "let mut {}_nonref = Clone::clone({});\n\t\t\t\t", $field_ident, $field_ident).unwrap();
							if new_var {
								let nonref_ident = format_ident!("{}_nonref", $field_ident);
								if $to_c {
									types.write_to_c_conversion_new_var(w, &nonref_ident, &$field.ty, Some(&gen_types), true);
								} else {
									types.write_from_c_conversion_new_var(w, &nonref_ident, &$field.ty, Some(&gen_types));
								}
								write!(w, "\n\t\t\t\t").unwrap();
							}
						} else if new_var {
							write!(w, "\n\t\t\t\t").unwrap();
						}
					} }
				}
				if let syn::Fields::Named(fields) = &var.fields {
					write!(w, " {{\n\t\t\t\t").unwrap();
					for field in fields.named.iter() {
						handle_field_a!(field, field.ident.as_ref().unwrap());
					}
				} else if let syn::Fields::Unnamed(fields) = &var.fields {
					write!(w, " {{\n\t\t\t\t").unwrap();
					for (idx, field) in fields.unnamed.iter().enumerate() {
						if !empty_tuple_variant {
							handle_field_a!(field, &format_ident!("{}", ('a' as u8 + idx as u8) as char));
						}
					}
				} else { write!(w, " ").unwrap(); }

				write!(w, "{}::{}", if $to_c { &c_variant_prefix } else { &native_variant_prefix }, var.ident).unwrap();

				macro_rules! handle_field_b {
					($field: expr, $field_ident: expr) => { {
						if export_status(&$field.attrs) == ExportStatus::TestOnly { continue; }
						let from_ref = $ref && $to_c && types.is_known_non_clone(&$field.ty, Some(&gen_types));
						if from_ref {
							types.write_to_c_conversion_from_ref_inline_prefix(w, &$field.ty, Some(&gen_types));
						} else if $to_c {
							types.write_to_c_conversion_inline_prefix(w, &$field.ty, Some(&gen_types), true);
						} else {
							types.write_from_c_conversion_prefix(w, &$field.ty, Some(&gen_types));
						}
						let borrow_ref = $ref && !$to_c && if let syn::Type::Reference(_) = &$field.ty { true } else { false };
						write!(w, "{}{}", $field_ident,
							if $ref && !borrow_ref && !from_ref { "_nonref" } else { "" }).unwrap();
						if from_ref {
							types.write_to_c_conversion_from_ref_inline_suffix(w, &$field.ty, Some(&gen_types));
						} else if $to_c {
							types.write_to_c_conversion_inline_suffix(w, &$field.ty, Some(&gen_types), true);
						} else {
							types.write_from_c_conversion_suffix(w, &$field.ty, Some(&gen_types));
						}
						write!(w, ",").unwrap();
					} }
				}

				if let syn::Fields::Named(fields) = &var.fields {
					write!(w, " {{").unwrap();
					for field in fields.named.iter() {
						if export_status(&field.attrs) == ExportStatus::TestOnly { continue; }
						write!(w, "\n\t\t\t\t\t{}: ", field.ident.as_ref().unwrap()).unwrap();
						handle_field_b!(field, field.ident.as_ref().unwrap());
					}
					writeln!(w, "\n\t\t\t\t}}").unwrap();
					write!(w, "\t\t\t}}").unwrap();
				} else if let syn::Fields::Unnamed(fields) = &var.fields {
					if !empty_tuple_variant || !$to_c {
						write!(w, " (").unwrap();
						for (idx, field) in fields.unnamed.iter().enumerate() {
							write!(w, "\n\t\t\t\t\t").unwrap();
							handle_field_b!(field, &format_ident!("{}", ('a' as u8 + idx as u8) as char));
						}
						writeln!(w, "\n\t\t\t\t)").unwrap();
					}
					write!(w, "\t\t\t}}").unwrap();
				}
				writeln!(w, ",").unwrap();
			}
			writeln!(w, "\t\t}}\n\t}}").unwrap();
		}
	}

	// Reference-holding enums are converted at any lifetime (the native alias fixes them to
	// 'static): values converted into C hold raw pointers, and values converted out of C borrow
	// from it.
	let native_ty_at = |lt: &str| format!("{}Import<{}>", e.ident, lifetimes.iter().map(|_| lt).collect::<Vec<_>>().join(", "));
	let (conv_lt_decl, conv_native_ty) = if borrows_refs {
		(format!("<{}>", lifetimes.join(", ")), native_ty_at(&lifetimes.join(", ")))
	} else {
		(String::new(), format!("native{}", e.ident))
	};
	if is_clonable {
		write_conv!(format!("to_native(&self) -> native{}", e.ident), false, true);
	} else if borrows_refs {
		write_conv!(format!("to_native(&self) -> {}", native_ty_at("'_")), false, true);
	}
	write_conv!(format!("into_native{}(self) -> {}", conv_lt_decl, conv_native_ty), false, false);
	if is_clonable || borrows_refs {
		let mut args = Vec::new();
		maybe_write_non_lifetime_generics(&mut args, &e.generics, &syn::PathArguments::None, &types);
		let fn_line = format!("from_native(native: &{}Import{}) -> Self", e.ident, String::from_utf8(args).unwrap());
		write_conv!(fn_line, true, true);
	}
	write_conv!(format!("native_into{}(native: {}) -> Self", conv_lt_decl, conv_native_ty), true, false);
	writeln!(w, "}}").unwrap();

	if needs_free {
		writeln!(w, "/// Frees any resources used by the {}", e.ident).unwrap();
		writeln!(w, "#[no_mangle]\npub extern \"C\" fn {}_free(this_ptr: {}) {{ }}", e.ident, e.ident).unwrap();
	}
	if is_clonable {
		writeln!(w, "/// Creates a copy of the {}", e.ident).unwrap();
		writeln!(w, "#[no_mangle]").unwrap();
		writeln!(w, "pub extern \"C\" fn {}_clone(orig: &{}) -> {} {{", e.ident, e.ident, e.ident).unwrap();
		writeln!(w, "\torig.clone()").unwrap();
		writeln!(w, "}}").unwrap();
		writeln!(w, "#[allow(unused)]").unwrap();
		writeln!(w, "/// Used only if an object of this type is returned as a trait impl by a method").unwrap();
		writeln!(w, "pub(crate) extern \"C\" fn {}_clone_void(this_ptr: *const c_void) -> *mut c_void {{", e.ident).unwrap();
		writeln!(w, "\tBox::into_raw(Box::new(unsafe {{ (*(this_ptr as *const {})).clone() }})) as *mut c_void", e.ident).unwrap();
		writeln!(w, "}}").unwrap();
	}

	writeln!(w, "#[allow(unused)]").unwrap();
	writeln!(w, "/// Used only if an object of this type is returned as a trait impl by a method").unwrap();
	writeln!(w, "pub(crate) extern \"C\" fn {}_free_void(this_ptr: *mut c_void) {{", e.ident).unwrap();
	writeln!(w, "\tlet _ = unsafe {{ Box::from_raw(this_ptr as *mut {}) }};\n}}", e.ident).unwrap();

	w.write_all(&constr).unwrap();
	write_cpp_wrapper(cpp_headers, &format!("{}", e.ident), needs_free, None);
}

fn writeln_fn<'a, 'b, W: std::io::Write>(w: &mut W, f: &'a syn::ItemFn, types: &mut TypeResolver<'b, 'a>) {
	match export_status(&f.attrs) {
		ExportStatus::Export => {},
		ExportStatus::NoExport|ExportStatus::TestOnly => return,
		ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
	}
	// (async fns cannot be mapped, like async methods)
	if f.sig.asyncness.is_some() { return; }
	let mut gen_types = GenericTypes::new(None);
	if !gen_types.learn_generics(&f.sig.generics, types) { return; }
	if types.sig_mentions_unexportable_generic(&f.sig, Some(&gen_types)) {
		eprintln!("Skipping {} as it mentions an unexportable generic struct", f.sig.ident);
		return;
	}

	writeln_fn_docs(w, &f.attrs, "", types, Some(&gen_types), f.sig.inputs.iter(), &f.sig.output);

	write!(w, "#[no_mangle]\npub extern \"C\" fn {}(", f.sig.ident).unwrap();


	write_method_params(w, &f.sig, "", types, Some(&gen_types), false, true, false);
	write!(w, " {{\n\t").unwrap();
	write_method_var_decl_body(w, &f.sig, "", types, Some(&gen_types), false);
	write!(w, "{}::{}", types.module_path, f.sig.ident).unwrap();

	let mut function_generic_args = Vec::new();
	maybe_write_generics(&mut function_generic_args, &f.sig.generics, &syn::PathArguments::None, types, true);
	if !function_generic_args.is_empty() {
		write!(w, "::{}", String::from_utf8(function_generic_args).unwrap()).unwrap();
	}
	write!(w, "(").unwrap();

	write_method_call_params(w, &f.sig, "", types, Some(&gen_types), "", false, "");
	writeln!(w, "\n}}\n").unwrap();
}

// ********************************
// *** File/Crate Walking Logic ***
// ********************************

fn convert_priv_mod<'a, 'b: 'a, W: std::io::Write>(w: &mut W, w_uses: &mut HashSet<String, NonRandomHash>, libast: &'b FullLibraryAST, crate_types: &CrateTypes<'b>, out_dir: &str, mod_path: &str, module: &'b syn::ItemMod) {
	// We want to ignore all items declared in this module (as they are not pub), but we still need
	// to give the ImportResolver any use statements, so we copy them here.
	let mut use_items = Vec::new();
	for item in module.content.as_ref().unwrap().1.iter() {
		if let syn::Item::Use(_) = item {
			use_items.push(item);
		}
	}
	let import_resolver = ImportResolver::from_borrowed_items(mod_path.splitn(2, "::").next().unwrap(), libast, mod_path, &use_items);
	let mut types = TypeResolver::new(mod_path, import_resolver, crate_types);

	writeln!(w, "mod {} {{\n{}", module.ident, DEFAULT_IMPORTS).unwrap();
	for item in module.content.as_ref().unwrap().1.iter() {
		match item {
			syn::Item::Mod(m) => convert_priv_mod(w, w_uses, libast, crate_types, out_dir, &format!("{}::{}", mod_path, module.ident), m),
			syn::Item::Impl(i) => {
				writeln_impl(w, w_uses, i, &mut types);
			},
			_ => {},
		}
	}
	writeln!(w, "}}").unwrap();
}

/// Do the Real Work of mapping an original file to C-callable wrappers. Creates a new file at
/// `out_path` and fills it with wrapper structs/functions to allow calling the things in the AST
/// at `module` from C.
fn convert_file<'a, 'b>(libast: &'a FullLibraryAST, crate_types: &CrateTypes<'a>, out_dir: &str, header_file: &mut File, cpp_header_file: &mut File) {
	for (module, astmod) in libast.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let ASTModule { ref attrs, ref items, ref submods } = astmod;
		assert_eq!(export_status(&attrs), ExportStatus::Export);

		let new_file_path = if submods.is_empty() {
			format!("{}/{}.rs", out_dir, module.replace("::", "/"))
		} else if module != "" {
			format!("{}/{}/mod.rs", out_dir, module.replace("::", "/"))
		} else {
			format!("{}/lib.rs", out_dir)
		};

		fn create_dir_recursive(path: &std::path::Path) {
			match std::fs::create_dir(path) {
				Ok(_) => {},
				Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
				Err(_) => {
					create_dir_recursive(path.parent().unwrap());
					std::fs::create_dir(path).expect("Failed to create output dir");
				},
			}
		}
		create_dir_recursive((&new_file_path.as_ref() as &std::path::Path).parent().unwrap());

		let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true)
			.open(new_file_path).expect("Unable to open new src file");
		let mut out_uses = HashSet::default();

		writeln!(out, "// This file is Copyright its original authors, visible in version control").unwrap();
		writeln!(out, "// history and in the source files from which this was generated.").unwrap();
		writeln!(out, "//").unwrap();
		writeln!(out, "// This file is licensed under the license available in the LICENSE or LICENSE.md").unwrap();
		writeln!(out, "// file in the root of this repository or, if no such file exists, the same").unwrap();
		writeln!(out, "// license as that which applies to the original source files from which this").unwrap();
		writeln!(out, "// source was automatically generated.").unwrap();
		writeln!(out, "").unwrap();

		writeln_docs(&mut out, &attrs, "");

		if module == "" {
			// Special-case the top-level lib.rs with various lint allows and a pointer to the c_types
			// and bitcoin hand-written modules.
			writeln!(out, "//! C Bindings").unwrap();
			writeln!(out, "#![allow(unknown_lints)]").unwrap();
			writeln!(out, "#![allow(non_camel_case_types)]").unwrap();
			writeln!(out, "#![allow(non_snake_case)]").unwrap();
			writeln!(out, "#![allow(unused_imports)]").unwrap();
			writeln!(out, "#![allow(unused_variables)]").unwrap();
			writeln!(out, "#![allow(unused_mut)]").unwrap();
			writeln!(out, "#![allow(unused_parens)]").unwrap();
			writeln!(out, "#![allow(unused_unsafe)]").unwrap();
			writeln!(out, "#![allow(unused_braces)]").unwrap();
			// TODO: We need to map deny(missing_docs) in the source crate(s)
			//writeln!(out, "#![deny(missing_docs)]").unwrap();

			writeln!(out, "#![cfg_attr(not(feature = \"std\"), no_std)]").unwrap();
			writeln!(out, "#[cfg(not(any(feature = \"std\", feature = \"no-std\")))]").unwrap();
			writeln!(out, "compile_error!(\"at least one of the `std` or `no-std` features must be enabled\");").unwrap();
			writeln!(out, "extern crate alloc;").unwrap();

			writeln!(out, "pub mod version;").unwrap();
			writeln!(out, "pub mod c_types;").unwrap();
			writeln!(out, "pub mod bitcoin;").unwrap();
		} else {
			writeln!(out, "{}", DEFAULT_IMPORTS).unwrap();
		}

		for m in submods {
			writeln!(out, "pub mod {};", m).unwrap();
		}

		eprintln!("\n\n\nConverting {} entries...\n", module);

		let import_resolver = ImportResolver::new(orig_crate, libast, module, items);
		let mut type_resolver = TypeResolver::new(module, import_resolver, crate_types);

		for item in items.iter() {
			match item {
				syn::Item::Use(_) => {}, // Handled above
				syn::Item::Static(_) => {},
				syn::Item::Enum(e) => {
					if let syn::Visibility::Public(_) = e.vis {
						writeln_enum(&mut out, &e, &mut type_resolver, header_file, cpp_header_file);
					}
				},
				syn::Item::Impl(i) => {
					writeln_impl(&mut out, &mut out_uses, &i, &mut type_resolver);
				},
				syn::Item::Struct(s) => {
					if let syn::Visibility::Public(_) = s.vis {
						writeln_struct(&mut out, &s, &mut type_resolver, header_file, cpp_header_file);
					}
				},
				syn::Item::Trait(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						// (Traits dropped in the first pass, eg sealed ones, are not written)
						if type_resolver.crate_types.traits.contains_key(&format!("{}::{}", module, t.ident)) {
							writeln_trait(&mut out, &t, &mut type_resolver, header_file, cpp_header_file);
						}
					}
				},
				syn::Item::Mod(m) => {
					convert_priv_mod(&mut out, &mut out_uses, libast, crate_types, out_dir, &format!("{}::{}", module, m.ident), m);
				},
				syn::Item::Const(c) => {
					// Re-export any primitive-type constants.
					if let syn::Visibility::Public(_) = c.vis {
						if let syn::Type::Path(p) = &*c.ty {
							let resolved_path = type_resolver.resolve_path(&p.path, None);
							if type_resolver.is_primitive(&resolved_path) {
								writeln_field_docs(&mut out, &c.attrs, "", &mut type_resolver, None, &*c.ty);
								writeln!(out, "\n#[no_mangle]").unwrap();
								writeln!(out, "pub static {}: {} = {}::{};", c.ident, resolved_path, module, c.ident).unwrap();
							}
						}
					}
				},
				syn::Item::Type(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						match export_status(&t.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}

						// (Aliases of primitives and non-path types are resolved wherever used)
						if type_resolver.crate_types.type_aliases.contains_key(&format!("{}::{}", module, t.ident)) { continue; }
						match &*t.ty {
							syn::Type::Path(p) => {
								let real_ty = type_resolver.resolve_path(&p.path, None);
								let real_generic_bounds = type_resolver.crate_types.opaques.get(&real_ty).map(|t| t.1).or(
									type_resolver.crate_types.priv_structs.get(&real_ty).map(|r| *r)).unwrap();
								let mut resolved_generics = t.generics.clone();

								// Assume blindly that the bounds in the struct definition where
								// clause matches any equivalent bounds on the type alias.
								assert!(resolved_generics.where_clause.is_none());
								resolved_generics.where_clause = real_generic_bounds.where_clause.clone();

								if let syn::PathArguments::AngleBracketed(real_generics) = &p.path.segments.last().unwrap().arguments {
									for (real_idx, real_param) in real_generics.args.iter().enumerate() {
										if let syn::GenericArgument::Type(syn::Type::Path(real_param_path)) = real_param {
											for param in resolved_generics.params.iter_mut() {
												if let syn::GenericParam::Type(type_param) = param {
													if Some(&type_param.ident) == real_param_path.path.get_ident() {
														if let syn::GenericParam::Type(real_type_param) = &real_generic_bounds.params[real_idx] {
															type_param.bounds = real_type_param.bounds.clone();
															type_param.default = real_type_param.default.clone();

														}
													}
												}
											}
										}
									}
								}

								writeln_opaque(&mut out, &t.ident, &format!("{}", t.ident), &resolved_generics, &t.attrs, &type_resolver, header_file, cpp_header_file);
								// The aliased generic struct's fields, with the alias' arguments
								// substituted for its parameters (eg PaymentForwardNode =
								// ForwardNode<ForwardTlvs>)
								let mut real_ty_it = real_ty.rsplitn(2, "::");
								let real_ident = real_ty_it.next().unwrap();
								let real_module = real_ty_it.next().unwrap();
								let real_struct = type_resolver.crate_types.lib_ast.modules.get(real_module).and_then(|m| m.items.iter().find_map(|it|
									if let syn::Item::Struct(rs) = it { if format!("{}", rs.ident) == real_ident { Some(rs) } else { None } } else { None }));
								if let Some(rs) = real_struct {
									let mut alias_gen_types = GenericTypes::new(Some(format!("{}::{}", module, t.ident)));
									let real_resolver = get_module_type_resolver!(real_ty, type_resolver.crate_types);
									if alias_gen_types.learn_generics_with_impls(&rs.generics, &p.path.segments.last().unwrap().arguments, &real_resolver) {
										writeln_struct_fields(&mut out, &format!("{}", t.ident), &t.ident, &rs.fields, &alias_gen_types, &mut type_resolver);
									}
								}
							},
							_ => {}
						}
					}
				},
				syn::Item::Fn(f) => {
					if let syn::Visibility::Public(_) = f.vis {
						writeln_fn(&mut out, &f, &mut type_resolver);
					}
				},
				syn::Item::Macro(_) => {},
				syn::Item::Verbatim(_) => {},
				syn::Item::ExternCrate(_) => {},
				_ => unimplemented!(),
			}
		}

		for use_stmt in out_uses {
			writeln!(out, "{}", use_stmt).unwrap();
		}

		out.flush().unwrap();
	}
}


/// Walk the FullLibraryAST, determining if impl aliases need to be marked cloneable.
/// Checks whether the given impl block (whose self type is the generic parameter `self_ident`)
/// requires `self_ident` to deref to an implementation of the trait named by `trait_path` -
/// either via a `Deref<Target = T>` bound with `T` bounded by the trait, or via a
/// `self_ident::Target: Trait` where-clause predicate.
fn blanket_derefs_to_impl(i: &syn::ItemImpl, self_ident: &syn::Ident, trait_path: &syn::Path) -> bool {
	let trait_ident = &trait_path.segments.last().unwrap().ident;
	// Look for a `Deref<Target = T>` bound on `self_ident` with `T: Trait`.
	for param in i.generics.params.iter() {
		if let syn::GenericParam::Type(t) = param {
			if t.ident != *self_ident { continue; }
			for bound in t.bounds.iter() {
				if let syn::TypeParamBound::Trait(tr) = bound {
					let seg = tr.path.segments.last().unwrap();
					if seg.ident != "Deref" { continue; }
					if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
						for arg in args.args.iter() {
							if let syn::GenericArgument::Binding(b) = arg {
								if b.ident != "Target" { continue; }
								if let syn::Type::Path(target) = &b.ty {
									if let Some(target_ident) = target.path.get_ident() {
										// Is the deref target a param bounded by the trait?
										for target_param in i.generics.params.iter() {
											if let syn::GenericParam::Type(tp) = target_param {
												if tp.ident != *target_ident { continue; }
												for tb in tp.bounds.iter() {
													if let syn::TypeParamBound::Trait(ttr) = tb {
														if ttr.path.segments.last().unwrap().ident == *trait_ident {
															return true;
														}
													}
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	// Look for a `self_ident::Target: Trait` where-clause predicate.
	if let Some(wh) = &i.generics.where_clause {
		for pred in wh.predicates.iter() {
			if let syn::WherePredicate::Type(t) = pred {
				if let syn::Type::Path(p) = &t.bounded_ty {
					if p.path.segments.len() == 2 && p.path.segments[0].ident == *self_ident &&
							p.path.segments[1].ident == "Target" {
						for bound in t.bounds.iter() {
							if let syn::TypeParamBound::Trait(tr) = bound {
								if tr.path.segments.last().unwrap().ident == *trait_ident {
									return true;
								}
							}
						}
					}
				}
			}
		}
	}
	false
}

fn walk_ast_second_pass<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>) {
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let ASTModule { ref attrs, ref items, .. } = astmod;
		assert_eq!(export_status(&attrs), ExportStatus::Export);

		let import_resolver = ImportResolver::new(orig_crate, ast_storage, module, items);
		let mut types = TypeResolver::new(module, import_resolver, crate_types);

		for item in items.iter() {
			match item {
				syn::Item::Impl(i) => {
					match export_status(&i.attrs) {
						ExportStatus::Export => {},
						ExportStatus::NoExport|ExportStatus::TestOnly => continue,
						ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
					}
					if let Some(trait_path) = i.trait_.as_ref() {
						if path_matches_nongeneric(&trait_path.1, &["core", "clone", "Clone"]) ||
						   path_matches_nongeneric(&trait_path.1, &["Clone"])
						{
							if let &syn::Type::Path(ref p) = &*i.self_ty {
								if let Some(resolved_path) = types.maybe_resolve_path(&p.path, None) {
									create_alias_for_impl(resolved_path, i, &mut types, |aliased_impl, types| {
										if let &syn::Type::Path(ref p) = &*aliased_impl.self_ty {
											if let Some(resolved_aliased_path) = types.maybe_resolve_path(&p.path, None) {
												crate_types.set_clonable("crate::".to_owned() + &resolved_aliased_path);
											}
										}
									});
								}
							}
						}
					}
					// Detect blanket implementations of a trait for any type which derefs to an
					// implementation of the trait. When one exists, the concrete trait structs we
					// generate get their implementation of the trait via the blanket impl (through
					// their `Deref` to the `*Ref` type), so we must not generate our own
					// (conflicting) implementation.
					if let Some(trait_path) = i.trait_.as_ref() {
						if let &syn::Type::Path(ref p) = &*i.self_ty {
							if let Some(self_ident) = p.path.get_ident() {
								let self_is_generic_param = i.generics.params.iter().any(|param|
									if let syn::GenericParam::Type(t) = param { t.ident == *self_ident } else { false });
								if self_is_generic_param && blanket_derefs_to_impl(i, self_ident, &trait_path.1) {
									if let Some(resolved_trait) = types.maybe_resolve_path(&trait_path.1, None) {
										crate_types.set_deref_impld(resolved_trait);
									}
								}
							}
						}
					}
				}
				_ => {}
			}
		}
	}
}

/// For methods on mirrored enums (which are called on a temporary native value), returns the
/// signature with a reference return type (`&T`, `Option<&T>`, `&[T]`) replaced by its owned
/// form, and the suffix cloning the returned reference into that form.
fn owned_ret_sig(sig: &syn::Signature) -> Option<(syn::Signature, &'static str)> {
	let rtype = if let syn::ReturnType::Type(_, ty) = &sig.output { &**ty } else { return None };
	let (new_ty, suffix): (syn::Type, &'static str) = match rtype {
		syn::Type::Reference(r) if r.mutability.is_none() => match &*r.elem {
			syn::Type::Slice(sl) => { let elem = &sl.elem; (parse_quote!(Vec<#elem>), ".to_vec()") },
			elem => (elem.clone(), ".clone()"),
		},
		syn::Type::Path(p) if p.qself.is_none() && p.path.segments.len() == 1 && format!("{}", p.path.segments[0].ident) == "Option" => {
			if let syn::PathArguments::AngleBracketed(args) = &p.path.segments[0].arguments {
				if let Some(syn::GenericArgument::Type(syn::Type::Reference(r))) = args.args.first() {
					if r.mutability.is_some() { return None; }
					let elem = &r.elem;
					(parse_quote!(Option<#elem>), ".cloned()")
				} else { return None; }
			} else { return None; }
		},
		_ => return None,
	};
	let mut new_sig = sig.clone();
	new_sig.output = syn::ReturnType::Type(Default::default(), Box::new(new_ty));
	Some((new_sig, suffix))
}

/// For a function returning `impl Iterator<Item = T>` (or `Item = &T`), returns the signature
/// rewritten to return `Vec<T>` and the suffix collecting the iterator into one (cloning
/// borrowed items), as C has no notion of a lazy iterator.
fn iter_ret_sig(sig: &syn::Signature) -> Option<(syn::Signature, &'static str)> {
	let rtype = if let syn::ReturnType::Type(_, ty) = &sig.output { &**ty } else { return None };
	let it = if let syn::Type::ImplTrait(it) = rtype { it } else { return None };
	for bound in it.bounds.iter() {
		if let syn::TypeParamBound::Trait(tb) = bound {
			let seg = tb.path.segments.last().unwrap();
			if seg.ident != "Iterator" { continue; }
			if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
				for arg in args.args.iter() {
					if let syn::GenericArgument::Binding(b) = arg {
						if b.ident != "Item" { continue; }
						let (new_ty, suffix): (syn::Type, &'static str) = match &b.ty {
							syn::Type::Reference(r) if r.mutability.is_none() => {
								let elem = &r.elem;
								(parse_quote!(Vec<#elem>), ".cloned().collect::<Vec<_>>()")
							},
							syn::Type::Reference(_) => return None,
							elem => (parse_quote!(Vec<#elem>), ".collect::<Vec<_>>()"),
						};
						let mut new_sig = sig.clone();
						new_sig.output = syn::ReturnType::Type(Default::default(), Box::new(new_ty));
						return Some((new_sig, suffix));
					}
				}
			}
		}
	}
	None
}

/// Returns true if the given return type is (or wraps in an Option) a mapped type with
/// lifetime parameters (eg `Option<PrintableString<'_>>`), which borrows from the receiver.
fn ret_holds_lifetime_type(output: &syn::ReturnType, types: &TypeResolver, generics: Option<&GenericTypes>) -> bool {
	let mut ty = if let syn::ReturnType::Type(_, ty) = output { &**ty } else { return false };
	if let syn::Type::Path(p) = ty {
		if let Some(seg) = p.path.segments.last() {
			if format!("{}", seg.ident) == "Option" {
				if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
					if let Some(syn::GenericArgument::Type(inner)) = args.args.first() { ty = inner; }
				}
			}
		}
	}
	if let syn::Type::Path(p) = ty {
		if let Some(resolved) = types.maybe_resolve_path(&p.path, generics) {
			if let Some((_, generics)) = types.crate_types.opaques.get(&resolved) {
				return generics.params.iter().any(|param| if let syn::GenericParam::Lifetime(_) = param { true } else { false });
			}
		}
	}
	false
}

fn bound_is_clone(bound: &syn::TypeParamBound) -> bool {
	if let syn::TypeParamBound::Trait(t) = bound {
		path_matches_nongeneric(&t.path, &["core", "clone", "Clone"]) || path_matches_nongeneric(&t.path, &["Clone"])
	} else { false }
}

fn has_derive_clone(attrs: &[syn::Attribute]) -> bool {
	attrs.iter().any(|attr| attr.path.is_ident("derive") && match attr.parse_meta() {
		Ok(syn::Meta::List(l)) => l.nested.iter().any(|n|
			if let syn::NestedMeta::Meta(syn::Meta::Path(p)) = n { p.is_ident("Clone") } else { false }),
		_ => false,
	})
}

/// Notes the traits whose C trait structs must be Clone because the given generics require
/// parameters bounded by them to be Clone: all type parameters if `all_params` (ie for a
/// `#[derive(Clone)]`), otherwise those bounded by `Clone` inline or in the where clause.
/// `outer_generics` provides the bounds of enclosing (impl-level) parameters which a method's
/// where clause may reference (eg `ChannelManager::new`'s `where L: Clone`). Parameters bounded
/// through `Deref` count via their `P::Target: Trait` predicates, as the C bindings substitute
/// the trait struct (which derefs to itself) for them.
fn note_clone_requirements(generics: &syn::Generics, outer_generics: Option<&syn::Generics>, all_params: bool, extra_bounds: &HashMap<String, Vec<&syn::TypeParamBound>>, resolver: &ImportResolver, crate_types: &mut CrateTypes) {
	let mut scopes: Vec<(&syn::Generics, bool)> = vec![(generics, all_params)];
	if let Some(outer) = outer_generics { scopes.push((outer, false)); }
	let mut clone_params = HashSet::new();
	for (gens, all) in scopes.iter() {
		for param in gens.params.iter() {
			if let syn::GenericParam::Type(tp) = param {
				if *all || tp.bounds.iter().any(bound_is_clone) { clone_params.insert(format!("{}", tp.ident)); }
			}
		}
		if let Some(wh) = &gens.where_clause {
			for pred in wh.predicates.iter() {
				if let syn::WherePredicate::Type(t) = pred {
					if let syn::Type::Path(p) = &t.bounded_ty {
						if let Some(id) = p.path.get_ident() {
							if t.bounds.iter().any(bound_is_clone) { clone_params.insert(format!("{}", id)); }
						}
					}
				}
			}
		}
	}
	if clone_params.is_empty() { return; }
	for (gens, _) in scopes.iter() {
		let inferred = crate_types.inferred_param_bounds.get(&(*gens as *const syn::Generics as usize)).cloned();
		let mut type_idx = 0;
		for param in gens.params.iter() {
			if let syn::GenericParam::Type(tp) = param {
				let this_idx = type_idx;
				type_idx += 1;
				if !clone_params.contains(&format!("{}", tp.ident)) { continue; }
				// (Bounds the struct leaves to its impl blocks count too)
				let mut bounds: Vec<&syn::TypeParamBound> = if tp.bounds.is_empty() {
					inferred.as_ref().and_then(|m| m.get(&this_idx)).cloned().unwrap_or_default()
				} else { tp.bounds.iter().collect() };
				if let Some(extra) = extra_bounds.get(&format!("{}", tp.ident)) { bounds.extend(extra.iter().cloned()); }
				for bound in bounds.iter() {
					if let syn::TypeParamBound::Trait(tb) = bound {
						if let Some(resolved) = resolver.maybe_resolve_path(&tb.path, None) {
							crate_types.clone_required_traits.insert(resolved);
						}
					}
				}
			}
		}
		if let Some(wh) = &gens.where_clause {
			for pred in wh.predicates.iter() {
				if let syn::WherePredicate::Type(t) = pred {
					if let syn::Type::Path(p) = &t.bounded_ty {
						let segs: Vec<String> = p.path.segments.iter().map(|seg| format!("{}", seg.ident)).collect();
						let applies = match segs.len() {
							1 => clone_params.contains(&segs[0]),
							2 => clone_params.contains(&segs[0]) && segs[1] == "Target",
							_ => false,
						};
						if !applies { continue; }
						for bound in t.bounds.iter() {
							if let syn::TypeParamBound::Trait(tb) = bound {
								if let Some(resolved) = resolver.maybe_resolve_path(&tb.path, None) {
									crate_types.clone_required_traits.insert(resolved);
								}
							}
						}
					}
				}
			}
		}
	}
}

/// Notes the Clone requirements (see note_clone_requirements) arising from one item (of the
/// given module items)
fn note_item_clone_requirements<'a>(item: &'a syn::Item, items: &'a [syn::Item], resolver: &ImportResolver, crate_types: &mut CrateTypes<'a>) {
	let no_extra = HashMap::new();
	match item {
		syn::Item::Struct(s) if has_derive_clone(&s.attrs) =>
			note_clone_requirements(&s.generics, None, true, &no_extra, resolver, crate_types),
		syn::Item::Enum(e) if has_derive_clone(&e.attrs) =>
			note_clone_requirements(&e.generics, None, true, &no_extra, resolver, crate_types),
		syn::Item::Fn(f) => note_clone_requirements(&f.sig.generics, None, false, &no_extra, resolver, crate_types),
		syn::Item::Impl(i) => {
			// Bounds the self type's struct leaves to its impl blocks apply to the impl's
			// parameters substituted for them (eg the (expanded) derived Clone impl's
			// `W: Clone` on `SyncFundingBuilder<W>`, where another impl bounds `W:
			// CoinSelectionSourceSync`)
			let mut extra: HashMap<String, Vec<&'a syn::TypeParamBound>> = HashMap::new();
			if let syn::Type::Path(p) = &*i.self_ty {
				if let Some(seg) = p.path.segments.last() {
					let st = items.iter().find_map(|it| if let syn::Item::Struct(st) = it {
						if st.ident == seg.ident { Some(st) } else { None } } else { None });
					if let (Some(st), syn::PathArguments::AngleBracketed(args)) = (st, &seg.arguments) {
						if let Some(inferred) = crate_types.inferred_param_bounds.get(&(&st.generics as *const syn::Generics as usize)) {
							let mut type_idx = 0;
							for arg in args.args.iter() {
								if let syn::GenericArgument::Type(ty) = arg {
									if let syn::Type::Path(ap) = ty {
										if let (Some(id), Some(b)) = (ap.path.get_ident(), inferred.get(&type_idx)) {
											extra.entry(format!("{}", id)).or_insert_with(Vec::new).extend(b.iter().cloned());
										}
									}
									type_idx += 1;
								}
							}
						}
					}
				}
			}
			if let Some((_, trait_path, _)) = &i.trait_ {
				if path_matches_nongeneric(trait_path, &["core", "clone", "Clone"]) || path_matches_nongeneric(trait_path, &["Clone"]) {
					note_clone_requirements(&i.generics, None, false, &extra, resolver, crate_types);
				}
			}
			for impl_item in i.items.iter() {
				if let syn::ImplItem::Method(m) = impl_item {
					note_clone_requirements(&m.sig.generics, Some(&i.generics), false, &extra, resolver, crate_types);
				}
			}
		},
		_ => {},
	}
}

fn walk_private_mod<'a>(ast_storage: &'a FullLibraryAST, orig_crate: &str, module: String, items: &'a syn::ItemMod, crate_types: &mut CrateTypes<'a>) {
	let import_resolver = ImportResolver::new(orig_crate, ast_storage, &module, &items.content.as_ref().unwrap().1);
	for item in items.content.as_ref().unwrap().1.iter() {
		note_item_clone_requirements(item, &items.content.as_ref().unwrap().1, &import_resolver, crate_types);
		match item {
			syn::Item::Mod(m) => walk_private_mod(ast_storage, orig_crate, format!("{}::{}", module, m.ident), m, crate_types),
			syn::Item::Impl(i) => {
				if let &syn::Type::Path(ref p) = &*i.self_ty {
					if let Some(trait_path) = i.trait_.as_ref() {
						if let Some(tp) = import_resolver.maybe_resolve_path(&trait_path.1, None) {
							if let Some(sp) = import_resolver.maybe_resolve_path(&p.path, None) {
								match crate_types.trait_impls.entry(sp.clone()) {
									hash_map::Entry::Occupied(mut e) => { e.get_mut().push(tp.clone()); },
									hash_map::Entry::Vacant(e) => { e.insert(vec![tp.clone()]); },
								}
								match crate_types.traits_impld.entry(tp) {
									hash_map::Entry::Occupied(mut e) => { e.get_mut().push(sp); },
									hash_map::Entry::Vacant(e) => { e.insert(vec![sp]); },
								}
							}
						}
					}
				}
			},
			_ => {},
		}
	}
}

/// Walk the FullLibraryAST, deciding how things will be mapped and adding tracking to CrateTypes.
/// Records the bounds generic structs' inherent impl blocks place on parameters the structs
/// themselves leave unbounded (see CrateTypes::inferred_param_bounds), for the given items
/// (and their private submodules).
fn infer_param_bounds<'a>(module: &str, items: &'a [syn::Item], crate_types: &mut CrateTypes<'a>) {
	for item in items.iter() {
		match item {
			syn::Item::Impl(i) => {
				if let Some((struct_ident, bounds)) = impl_param_bounds(i) {
					let st = items.iter().find_map(|it| if let syn::Item::Struct(st) = it {
						if format!("{}", st.ident) == struct_ident { Some(st) } else { None } } else { None });
					if let Some(st) = st {
						for (idx, b) in bounds {
							let unbounded = st.generics.params.iter().filter_map(|p| if let syn::GenericParam::Type(tp) = p { Some(tp) } else { None })
								.nth(idx).map(|tp| tp.bounds.is_empty()).unwrap_or(false);
							if unbounded {
								crate_types.inferred_param_bounds.entry(&st.generics as *const syn::Generics as usize)
									.or_insert_with(HashMap::new).entry(idx).or_insert_with(|| b.clone());
								crate_types.inferred_param_bounds_by_path.entry(format!("{}::{}", module, struct_ident))
									.or_insert_with(HashMap::new).entry(idx).or_insert(b);
							}
						}
					}
				}
			},
			syn::Item::Mod(m) => {
				if let Some((_, sub_items)) = &m.content { infer_param_bounds(&format!("{}::{}", module, m.ident), sub_items, crate_types); }
			},
			_ => {},
		}
	}
}

fn walk_ast_first_pass<'a>(ast_storage: &'a FullLibraryAST, crate_types: &mut CrateTypes<'a>) {
	for (module, astmod) in ast_storage.modules.iter() {
		infer_param_bounds(module, &astmod.items, crate_types);
	}
	for (module, astmod) in ast_storage.modules.iter() {
		let ASTModule { ref attrs, ref items, submods: _ } = astmod;
		assert_eq!(export_status(&attrs), ExportStatus::Export);
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let import_resolver = ImportResolver::new(orig_crate, ast_storage, module, items);

		for item in items.iter() {
			note_item_clone_requirements(item, items, &import_resolver, crate_types);
			match item {
				syn::Item::Struct(s) => {
					if let syn::Visibility::Public(_) = s.vis {
						let struct_path = format!("{}::{}", module, s.ident);
						match export_status(&s.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => {
								crate_types.priv_structs.insert(struct_path, &s.generics);
								continue
							},
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						crate_types.opaques.insert(struct_path, (&s.ident, &s.generics));
					}
				},
				syn::Item::Trait(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						match export_status(&t.attrs) {
							ExportStatus::Export|ExportStatus::NotImplementable => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
						}
						let trait_path = format!("{}::{}", module, t.ident);
						walk_supertraits!(t, None, (
							("Clone", _, _) => {
								crate_types.set_clonable("crate::".to_owned() + &trait_path);
							},
							(_, _, _) => {}
						) );
						crate_types.traits.insert(trait_path, &t);
					}
				},
				syn::Item::Type(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						match export_status(&t.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						let type_path = format!("{}::{}", module, t.ident);
						// Aliases of primitives (eg `type SerialId = u64`) are resolved to the
						// primitive wherever they are used, like non-path aliases
						let aliases_primitive = if let syn::Type::Path(p) = &*t.ty {
							match import_resolver.maybe_resolve_path(&p.path, None).as_deref() {
								Some("u8")|Some("u16")|Some("u32")|Some("u64")|Some("u128")|Some("usize")|
								Some("i8")|Some("i16")|Some("i32")|Some("i64")|Some("f32")|Some("f64")|Some("bool") => true,
								_ => false,
							}
						} else { false };
						match &*t.ty {
							syn::Type::Path(p) if !aliases_primitive => {
								// If its a path with no generics, assume we don't map the aliased type and map it opaque
								let args_obj = p.path.segments.last().unwrap().arguments.clone();
								match crate_types.reverse_alias_map.entry(import_resolver.maybe_resolve_path(&p.path, None).unwrap()) {
									hash_map::Entry::Occupied(mut e) => { e.get_mut().push((type_path.clone(), args_obj)); },
									hash_map::Entry::Vacant(e) => { e.insert(vec![(type_path.clone(), args_obj)]); },
								}

								crate_types.opaques.insert(type_path, (&t.ident, &t.generics));
							},
							_ => {
								crate_types.type_aliases.insert(type_path, import_resolver.resolve_imported_refs((*t.ty).clone()));
							}
						}
					}
				},
				syn::Item::Enum(e) if is_enum_opaque(e) => {
					if let syn::Visibility::Public(_) = e.vis {
						match export_status(&e.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						let enum_path = format!("{}::{}", module, e.ident);
						crate_types.opaques.insert(enum_path, (&e.ident, &e.generics));
					}
				},
				syn::Item::Enum(e) => {
					if let syn::Visibility::Public(_) = e.vis {
						match export_status(&e.attrs) {
							ExportStatus::Export => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
						}
						// (Uninhabited enums are not mapped, see writeln_enum)
						if e.variants.is_empty() { continue; }
						let enum_path = format!("{}::{}", module, e.ident);
						crate_types.mirrored_enums.insert(enum_path, &e);
					}
				},
				syn::Item::Impl(i) => {
					if let &syn::Type::Path(ref p) = &*i.self_ty {
						if let Some(trait_path) = i.trait_.as_ref() {
							if path_matches_nongeneric(&trait_path.1, &["core", "clone", "Clone"]) ||
							   path_matches_nongeneric(&trait_path.1, &["Clone"]) {
								if let Some(full_path) = import_resolver.maybe_resolve_path(&p.path, None) {
									crate_types.set_clonable("crate::".to_owned() + &full_path);
								}
							}
							if let Some(tp) = import_resolver.maybe_resolve_path(&trait_path.1, None) {
								if let Some(sp) = import_resolver.maybe_resolve_path(&p.path, None) {
									match crate_types.trait_impls.entry(sp.clone()) {
										hash_map::Entry::Occupied(mut e) => { e.get_mut().push(tp.clone()); },
										hash_map::Entry::Vacant(e) => { e.insert(vec![tp.clone()]); },
									}
									match crate_types.traits_impld.entry(tp) {
										hash_map::Entry::Occupied(mut e) => { e.get_mut().push(sp); },
										hash_map::Entry::Vacant(e) => { e.insert(vec![sp]); },
									}
								}
							}
						}
					}
				},
				syn::Item::Mod(m) => walk_private_mod(ast_storage, orig_crate, format!("{}::{}", module, m.ident), m, crate_types),
				_ => {},
			}
		}
	}

	// Traits with a supertrait which cannot be mapped (eg the sealed ForwardTlvsInfo, whose
	// supertrait lives in a private module) can neither be implemented by foreign code nor
	// exported, so are not mapped at all.
	let mut sealed = Vec::new();
	for (path, t) in crate_types.traits.iter() {
		let resolver = get_module_type_resolver!(path, crate_types);
		let mut mappable = true;
		walk_supertraits!(t, Some(&resolver), (
			(s, i, _) => {
				let handled = crate_types.traits.contains_key(s) || s == "lightning::util::ser::Writeable" ||
					match &format!("{}", i) as &str {
						"Clone"|"Eq"|"PartialEq"|"Hash"|"Debug"|"Send"|"Sync"|"Sized"|"Default"|"Copy"|"PartialOrd"|"Ord" => true,
						_ => false,
					};
				if !handled { mappable = false; }
			}
		) );
		if !mappable { sealed.push(path.clone()); }
	}
	for path in sealed {
		eprintln!("Not mapping trait {} as it has a supertrait which cannot be mapped", path);
		crate_types.traits.remove(&path);
	}

	// Generic structs whose parameters are not understood are only exported through their
	// aliases (see writeln_struct). Where none exist (eg typestate builders), the struct is
	// not exported at all, and references to it (eg in functions returning the builder) must
	// not be mapped either, so treat it like a no-export struct.
	fn find_unexportable_generic_structs(module: &str, items: &[syn::Item], crate_types: &CrateTypes, unexportable: &mut Vec<String>) {
		for item in items.iter() {
			match item {
				syn::Item::Struct(s) if !s.generics.params.is_empty() => {
					let path = format!("{}::{}", module, s.ident);
					if !crate_types.opaques.contains_key(&path) || crate_types.reverse_alias_map.contains_key(&path) { continue; }
					let resolver = get_module_type_resolver!(path, crate_types);
					let mut gen_types = GenericTypes::new(Some(path.clone()));
					if !gen_types.learn_generics(&s.generics, &resolver) {
						unexportable.push(path);
					}
				},
				syn::Item::Mod(m) => {
					if let Some((_, sub_items)) = &m.content {
						find_unexportable_generic_structs(&format!("{}::{}", module, m.ident), sub_items, crate_types, unexportable);
					}
				},
				_ => {},
			}
		}
	}
	let mut unexportable = Vec::new();
	for (module, astmod) in ast_storage.modules.iter() {
		find_unexportable_generic_structs(module, &astmod.items, crate_types, &mut unexportable);
	}
	for path in unexportable {
		eprintln!("Not exporting {} as its generic parameters are not understood and it has no aliases", path);
		let (_, generics) = crate_types.opaques.remove(&path).unwrap();
		crate_types.priv_structs.insert(path.clone(), generics);
		crate_types.unexportable_generics.insert(path);
	}

	// Traits whose C structs must be Clone: those noted above (bounding parameters which the
	// mapped code requires to be Clone), and their subtraits. Traits declaring Clone themselves
	// already get a cloned callback, so need no synthesized supertrait.
	let mut required: HashSet<String> = crate_types.clone_required_traits.iter()
		.filter(|p| crate_types.traits.contains_key(*p)).cloned().collect();
	// Non-exported traits bounding such parameters map as their single (opaque) implementor,
	// whose C struct is then what must be Clone (see CrateTypes::clone_required_implementors)
	let implementors: HashSet<String> = crate_types.clone_required_traits.iter()
		.filter(|p| !crate_types.traits.contains_key(*p))
		.filter_map(|p| crate_types.traits_impld.get(p))
		.filter(|impls| impls.len() == 1 && crate_types.opaques.contains_key(&impls[0]))
		.map(|impls| impls[0].clone()).collect();
	crate_types.clone_required_implementors = implementors;
	loop {
		let mut added = Vec::new();
		for (path, t) in crate_types.traits.iter() {
			if required.contains(path) { continue; }
			let resolver = get_module_type_resolver!(path, crate_types);
			walk_supertraits!(t, Some(&resolver), (
				(s, _i, _) => { if required.contains(s) { added.push(path.clone()); } }
			) );
		}
		if added.is_empty() { break; }
		for p in added { required.insert(p); }
	}
	// Aliases of clonable generic structs are clonable
	let alias_clonables: Vec<String> = crate_types.reverse_alias_map.iter().filter(|(real, _)| crate_types.is_clonable(&format!("crate::{}", real)))
		.flat_map(|(_, aliases)| aliases.iter().map(|(alias, _)| format!("crate::{}", alias))).collect();
	for alias in alias_clonables { crate_types.set_clonable(alias); }
	required.retain(|p| !crate_types.traits.get(p).unwrap().supertraits.iter().any(bound_is_clone));
	for p in required.iter() {
		eprintln!("Trait {} must be Clone as the mapped code requires implementations to be", p);
		crate_types.set_clonable("crate::".to_owned() + p);
	}
	crate_types.finalize_clone_required_traits(required);
}

fn main() {
	let args: Vec<String> = env::args().collect();
	if args.len() != 5 && args.len() != 6 {
		eprintln!("Usage: target/dir derived_templates.rs extra/includes.h extra/cpp/includes.hpp [uniffi/src/dir]");
		process::exit(1);
	}

	let mut derived_templates = std::fs::OpenOptions::new().write(true).create(true).truncate(true)
		.open(&args[2]).expect("Unable to open new header file");
	writeln!(&mut derived_templates, "{}", DEFAULT_IMPORTS).unwrap();
	let mut header_file = std::fs::OpenOptions::new().write(true).create(true).truncate(true)
		.open(&args[3]).expect("Unable to open new header file");
	let mut cpp_header_file = std::fs::OpenOptions::new().write(true).create(true).truncate(true)
		.open(&args[4]).expect("Unable to open new header file");

	writeln!(header_file, "#if defined(__GNUC__)").unwrap();
	writeln!(header_file, "#define MUST_USE_STRUCT __attribute__((warn_unused))").unwrap();
	writeln!(header_file, "#define MUST_USE_RES __attribute__((warn_unused_result))").unwrap();
	writeln!(header_file, "#else").unwrap();
	writeln!(header_file, "#define MUST_USE_STRUCT").unwrap();
	writeln!(header_file, "#define MUST_USE_RES").unwrap();
	writeln!(header_file, "#endif").unwrap();
	writeln!(header_file, "#if defined(__clang__)").unwrap();
	writeln!(header_file, "#define NONNULL_PTR _Nonnull").unwrap();
	writeln!(header_file, "#else").unwrap();
	writeln!(header_file, "#define NONNULL_PTR").unwrap();
	writeln!(header_file, "#endif").unwrap();
	writeln!(cpp_header_file, "#include <string.h>\nnamespace LDK {{").unwrap();

	// Write a few manually-defined types into the C++ header file
	write_cpp_wrapper(&mut cpp_header_file, "Str", true, None);
	write_cpp_wrapper(&mut cpp_header_file, "ECDSASignature", false, None);

	// First parse the full crate's ASTs, caching them so that we can hold references to the AST
	// objects in other datastructures:
	let mut lib_src = String::new();
	std::io::stdin().lock().read_to_string(&mut lib_src).unwrap();
	let lib_syntax = syn::parse_file(&lib_src).expect("Unable to parse file");
	let libast = FullLibraryAST::load_lib(lib_syntax);

	// ...then walk the ASTs tracking what types we will map, and how, so that we can resolve them
	// when parsing other file ASTs...
	let mut libtypes = CrateTypes::new(&mut derived_templates, &libast);
	walk_ast_first_pass(&libast, &mut libtypes);

	// ... using the generated data, determine a few additional fields, specifically which type
	// aliases are to be clone-able...
	walk_ast_second_pass(&libast, &libtypes);

	// ... finally, do the actual file conversion/mapping, writing out types as we go.
	convert_file(&libast, &libtypes, &args[1], &mut header_file, &mut cpp_header_file);

	// The hand-written parts of the bindings crate (c_types/mod.rs) use a few derived
	// container types which the mapped code may not otherwise require, so derive them
	// regardless.
	const HANDWRITTEN_CONTAINER_USES: &[&str] = &["Option<bitcoin::Address>"];
	{
		let types = get_module_type_resolver!("lightning::lib", &libtypes);
		for ty in HANDWRITTEN_CONTAINER_USES {
			let parsed: syn::Type = syn::parse_str(ty).unwrap();
			types.write_c_type(&mut std::io::sink(), &parsed, None, false);
		}
	}

	// If we were given a uniffi output directory, build the parallel uniffi-exported crate.
	if args.len() == 6 {
		let uniffi_types = uniffi_gen::walk_ast_uniffi(&libast, &libtypes);
		uniffi_gen::write_uniffi_crate(&libast, &libtypes, &uniffi_types, &args[5]);
	}

	// For container templates which we created while walking the crate, make sure we add C++
	// mapped types so that C++ users can utilize the auto-destructors available.
	for (ty, has_destructor) in libtypes.templates_defined.borrow().iter() {
		write_cpp_wrapper(&mut cpp_header_file, ty, *has_destructor, None);
	}
	writeln!(cpp_header_file, "}}").unwrap();

	header_file.flush().unwrap();
	cpp_header_file.flush().unwrap();
	derived_templates.flush().unwrap();
}
