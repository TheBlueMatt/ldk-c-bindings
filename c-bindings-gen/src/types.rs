// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash;

use proc_macro2::{TokenTree, Span};
use quote::format_ident;
use syn::parse_quote;

// The following utils are used purely to build our known types maps - they break down all the
// types we need to resolve to include the given object, and no more.

pub fn first_seg_is_stdlib(first_seg_str: &str) -> bool {
	first_seg_str == "std" || first_seg_str == "core" || first_seg_str == "alloc"
}

pub fn single_ident_generic_path_to_ident(p: &syn::Path) -> Option<&syn::Ident> {
	if p.segments.len() == 1 {
		Some(&p.segments.iter().next().unwrap().ident)
	} else { None }
}

pub fn path_matches_nongeneric(p: &syn::Path, exp: &[&str]) -> bool {
	if p.segments.len() != exp.len() { return false; }
	for (seg, e) in p.segments.iter().zip(exp.iter()) {
		if seg.arguments != syn::PathArguments::None { return false; }
		if &format!("{}", seg.ident) != *e { return false; }
	}
	true
}

#[derive(Debug, PartialEq)]
pub enum ExportStatus {
	Export,
	NoExport,
	TestOnly,
	/// This is used only for traits to indicate that users should not be able to implement their
	/// own version of a trait, but we should export Rust implementations of the trait (and the
	/// trait itself).
	/// Concretly, this means that we do not implement the Rust trait for the C trait struct.
	NotImplementable,
}
/// Gets the ExportStatus of an object (struct, fn, etc) given its attributes.
pub fn export_status(attrs: &[syn::Attribute]) -> ExportStatus {
	for attr in attrs.iter() {
		let tokens_clone = attr.tokens.clone();
		let mut token_iter = tokens_clone.into_iter();
		if let Some(token) = token_iter.next() {
			match token {
				TokenTree::Punct(c) if c.as_char() == '=' => {
					// Really not sure where syn gets '=' from here -
					// it somehow represents '///' or '//!'
				},
				TokenTree::Group(g) => {
					if format!("{}", single_ident_generic_path_to_ident(&attr.path).unwrap()) == "cfg" {
						let mut iter = g.stream().into_iter();
						if let TokenTree::Ident(i) = iter.next().unwrap() {
							if i == "any" {
								// #[cfg(any(test, feature = ""))]
								if let TokenTree::Group(g) = iter.next().unwrap() {
									let mut all_test = true;
									for token in g.stream().into_iter() {
										if let TokenTree::Ident(i) = token {
											match format!("{}", i).as_str() {
												"test" => {},
												"feature" => {},
												_ => all_test = false,
											}
										} else if let TokenTree::Literal(lit) = token {
											if format!("{}", lit) != "fuzztarget" {
												all_test = false;
											}
										}
									}
									if all_test { return ExportStatus::TestOnly; }
								}
							} else if i == "test" {
								return ExportStatus::TestOnly;
							}
						}
					}
					continue; // eg #[derive()]
				},
				_ => unimplemented!(),
			}
		} else { continue; }
		match token_iter.next().unwrap() {
			TokenTree::Literal(lit) => {
				let line = format!("{}", lit);
				if line.contains("(C-not exported)") || line.contains("This is not exported to bindings users") {
					return ExportStatus::NoExport;
				} else if line.contains("(C-not implementable)") {
					return ExportStatus::NotImplementable;
				}
			},
			_ => unimplemented!(),
		}
	}
	ExportStatus::Export
}

/// Returns true if the enum will be mapped as an opaue (ie struct with a pointer to the underlying
/// type), otherwise it is mapped into a transparent, C-compatible version of itself.
pub fn is_enum_opaque(e: &syn::ItemEnum) -> bool {
	for var in e.variants.iter() {
		if let syn::Fields::Named(fields) = &var.fields {
			for field in fields.named.iter() {
				match export_status(&field.attrs) {
					ExportStatus::Export|ExportStatus::TestOnly => {},
					ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
					ExportStatus::NoExport => return true,
				}
			}
		} else if let syn::Fields::Unnamed(fields) = &var.fields {
			for field in fields.unnamed.iter() {
				match export_status(&field.attrs) {
					ExportStatus::Export|ExportStatus::TestOnly => {},
					ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
					ExportStatus::NoExport => return true,
				}
			}
		}
	}
	false
}

/// A stack of sets of generic resolutions.
///
/// This tracks the template parameters for a function, struct, or trait, allowing resolution into
/// a concrete type. By pushing a new context onto the stack, this can track a function's template
/// parameters inside of a generic struct or trait.
///
/// It maps both direct types as well as Deref<Target = X>, mapping them via the provided
/// TypeResolver's resolve_path function (ie traits map to the concrete jump table, structs to the
/// concrete C container struct, etc).
#[must_use]
pub struct GenericTypes<'a, 'b> {
	self_ty: Option<String>,
	parent: Option<&'b GenericTypes<'b, 'b>>,
	typed_generics: HashMap<&'a syn::Ident, String>,
	default_generics: HashMap<&'a syn::Ident, (syn::Type, syn::Type, syn::Type)>,
	/// Associated types projected from trait-bounded parameters (eg `SP::EcdsaSigner` for
	/// `SP: SignerProvider`), keyed by (parameter, associated type) and resolved to the
	/// associated type's own trait bound.
	assoc_generics: HashMap<(String, String), String>,
}
impl<'a, 'p: 'a> GenericTypes<'a, 'p> {

	/// Attempt to resolve a Path as a generic parameter and return the full path. as both a string
	/// and syn::Path.
	pub fn maybe_resolve_path<'b>(&'b self, path: &syn::Path) -> Option<&'b String> {
		if let Some(ident) = path.get_ident() {
			if let Some(ty) = &self.self_ty {
				if format!("{}", ident) == "Self" {
					return Some(&ty);
				}
			}
			if let Some(res) = self.typed_generics.get(ident) {
				return Some(res);
			}
		} else {
			// Associated types are usually specified as "Self::Generic", so we check for that
			// explicitly here, as well as for projections from trait-bounded parameters (eg
			// "SP::EcdsaSigner", see learn_projected_assoc_types).
			let mut it = path.segments.iter();
			if path.segments.len() == 2 {
				let first = format!("{}", it.next().unwrap().ident);
				let ident = &it.next().unwrap().ident;
				if first == "Self" {
					if let Some(res) = self.typed_generics.get(ident) {
						return Some(res);
					}
				} else if let Some(res) = self.assoc_generics.get(&(first, format!("{}", ident))) {
					return Some(res);
				}
			}
		}
		if let Some(parent) = self.parent {
			parent.maybe_resolve_path(path)
		} else {
			None
		}
	}
}

pub trait ResolveType<'a> { fn resolve_type(&'a self, ty: &'a syn::Type) -> &'a syn::Type; }
impl<'a, 'b, 'c: 'a + 'b> ResolveType<'c> for Option<&GenericTypes<'a, 'b>> {
	fn resolve_type(&'c self, ty: &'c syn::Type) -> &'c syn::Type {
		if let Some(us) = self {
			match ty {
				syn::Type::Path(p) => {
					if let Some(ident) = p.path.get_ident() {
						if let Some((ty, _, _)) = us.default_generics.get(ident) {
							return self.resolve_type(ty);
						}
					}
				},
				syn::Type::Reference(syn::TypeReference { elem, mutability, .. }) => {
					if let syn::Type::Path(p) = &**elem {
						if let Some(ident) = p.path.get_ident() {
							if let Some((_, refty, mut_ref_ty)) = us.default_generics.get(ident) {
								if mutability.is_some() {
									return self.resolve_type(mut_ref_ty);
								} else {
									return self.resolve_type(refty);
								}
							}
						}
					}
				}
				_ => {},
			}
			us.parent.resolve_type(ty)
		} else { ty }
	}
}

#[derive(Clone, PartialEq)]
// The type of declaration and the object itself
pub enum DeclType<'a> {
	MirroredEnum,
	Trait(&'a syn::ItemTrait),
	StructImported { generics: &'a syn::Generics  },
	StructIgnored,
	EnumIgnored { generics: &'a syn::Generics },
}

pub struct ImportResolver<'mod_lifetime, 'crate_lft: 'mod_lifetime> {
	pub crate_name: &'mod_lifetime str,
	library: &'crate_lft FullLibraryAST,
	module_path: &'mod_lifetime str,
	imports: HashMap<syn::Ident, (String, syn::Path)>,
	declared: HashMap<syn::Ident, DeclType<'crate_lft>>,
	priv_modules: HashSet<syn::Ident>,
}
impl<'mod_lifetime, 'crate_lft: 'mod_lifetime> ImportResolver<'mod_lifetime, 'crate_lft> {
	fn walk_use_intern<F: FnMut(syn::Ident, (String, syn::Path))>(
		crate_name: &str, module_path: &str, dependencies: &HashSet<syn::Ident>, u: &syn::UseTree,
		partial_path: &str,
		mut path: syn::punctuated::Punctuated<syn::PathSegment, syn::token::Colon2>, handle_use: &mut F
	) {
		let new_path;
		macro_rules! push_path {
			($ident: expr, $path_suffix: expr) => {
				if partial_path == "" && format!("{}", $ident) == "super" {
					let mut mod_iter = module_path.rsplitn(2, "::");
					mod_iter.next().unwrap();
					let super_mod = mod_iter.next().unwrap();
					new_path = format!("{}{}", super_mod, $path_suffix);
					assert_eq!(path.len(), 0);
					for module in super_mod.split("::") {
						path.push(syn::PathSegment { ident: syn::Ident::new(module, Span::call_site()), arguments: syn::PathArguments::None });
					}
				} else if partial_path == "" && format!("{}", $ident) == "self" {
					new_path = format!("{}{}", module_path, $path_suffix);
					for module in module_path.split("::") {
						path.push(syn::PathSegment { ident: syn::Ident::new(module, Span::call_site()), arguments: syn::PathArguments::None });
					}
				} else if partial_path == "" && format!("{}", $ident) == "crate" {
					new_path = format!("{}{}", crate_name, $path_suffix);
					let crate_name_ident = format_ident!("{}", crate_name);
					path.push(parse_quote!(#crate_name_ident));
				} else if partial_path == "" && !dependencies.contains(&$ident) {
					new_path = format!("{}::{}{}", module_path, $ident, $path_suffix);
					for module in module_path.split("::") {
						path.push(syn::PathSegment { ident: syn::Ident::new(module, Span::call_site()), arguments: syn::PathArguments::None });
					}
					let ident_str = format_ident!("{}", $ident);
					path.push(parse_quote!(#ident_str));
				} else if format!("{}", $ident) == "self" {
					let mut path_iter = partial_path.rsplitn(2, "::");
					path_iter.next().unwrap();
					new_path = path_iter.next().unwrap().to_owned();
				} else {
					new_path = format!("{}{}{}", partial_path, $ident, $path_suffix);
				}
				let ident = &$ident;
				path.push(parse_quote!(#ident));
			}
		}
		match u {
			syn::UseTree::Path(p) => {
				push_path!(p.ident, "::");
				Self::walk_use_intern(crate_name, module_path, dependencies, &p.tree, &new_path, path, handle_use);
			},
			syn::UseTree::Name(n) => {
				push_path!(n.ident, "");
				let imported_ident = syn::Ident::new(new_path.rsplitn(2, "::").next().unwrap(), Span::call_site());
				handle_use(imported_ident, (new_path, syn::Path { leading_colon: Some(syn::Token![::](Span::call_site())), segments: path }));
			},
			syn::UseTree::Group(g) => {
				for i in g.items.iter() {
					Self::walk_use_intern(crate_name, module_path, dependencies, i, partial_path, path.clone(), handle_use);
				}
			},
			syn::UseTree::Rename(r) => {
				push_path!(r.ident, "");
				handle_use(r.rename.clone(), (new_path, syn::Path { leading_colon: Some(syn::Token![::](Span::call_site())), segments: path }));
			},
			syn::UseTree::Glob(_) => {
				eprintln!("Ignoring * use for {} - this may result in resolution failures", partial_path);
			},
		}
	}

	fn process_use_intern(crate_name: &str, module_path: &str, dependencies: &HashSet<syn::Ident>,
		imports: &mut HashMap<syn::Ident, (String, syn::Path)>, u: &syn::UseTree, partial_path: &str,
		path: syn::punctuated::Punctuated<syn::PathSegment, syn::token::Colon2>
	) {
		Self::walk_use_intern(crate_name, module_path, dependencies, u, partial_path, path,
			&mut |k, v| { imports.insert(k, v); });
	}

	fn process_use(crate_name: &str, module_path: &str, dependencies: &HashSet<syn::Ident>, imports: &mut HashMap<syn::Ident, (String, syn::Path)>, u: &syn::ItemUse) {
		if u.leading_colon.is_some() { eprintln!("Ignoring leading-colon use!"); return; }
		Self::process_use_intern(crate_name, module_path, dependencies, imports, &u.tree, "", syn::punctuated::Punctuated::new());
	}

	fn insert_primitive(imports: &mut HashMap<syn::Ident, (String, syn::Path)>, id: &str) {
		let ident = format_ident!("{}", id);
		let path = parse_quote!(#ident);
		imports.insert(ident, (id.to_owned(), path));
	}

	pub fn new(crate_name: &'mod_lifetime str, library: &'crate_lft FullLibraryAST, module_path: &'mod_lifetime str, contents: &'crate_lft [syn::Item]) -> Self {
		Self::from_borrowed_items(crate_name, library, module_path, &contents.iter().map(|a| a).collect::<Vec<_>>())
	}
	pub fn from_borrowed_items(crate_name: &'mod_lifetime str, library: &'crate_lft FullLibraryAST, module_path: &'mod_lifetime str, contents: &[&'crate_lft syn::Item]) -> Self {
		let mut imports = HashMap::new();
		// Add primitives to the "imports" list:
		Self::insert_primitive(&mut imports, "bool");
		Self::insert_primitive(&mut imports, "u128");
		Self::insert_primitive(&mut imports, "i64");
		Self::insert_primitive(&mut imports, "i32");
		Self::insert_primitive(&mut imports, "f64");
		Self::insert_primitive(&mut imports, "u64");
		Self::insert_primitive(&mut imports, "u32");
		Self::insert_primitive(&mut imports, "u16");
		Self::insert_primitive(&mut imports, "u8");
		Self::insert_primitive(&mut imports, "usize");
		Self::insert_primitive(&mut imports, "str");
		Self::insert_primitive(&mut imports, "String");

		// These are here to allow us to print native Rust types in trait fn impls even if we don't
		// have C mappings:
		Self::insert_primitive(&mut imports, "Result");
		Self::insert_primitive(&mut imports, "Vec");
		Self::insert_primitive(&mut imports, "Option");

		let mut declared = HashMap::new();
		let mut priv_modules = HashSet::new();

		for item in contents.iter() {
			match item {
				syn::Item::Use(u) => Self::process_use(crate_name, module_path, &library.dependencies, &mut imports, &u),
				syn::Item::Struct(s) => {
					if let syn::Visibility::Public(_) = s.vis {
						match export_status(&s.attrs) {
							ExportStatus::Export => { declared.insert(s.ident.clone(), DeclType::StructImported { generics: &s.generics }); },
							ExportStatus::NoExport => { declared.insert(s.ident.clone(), DeclType::StructIgnored); },
							ExportStatus::TestOnly => continue,
							ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
						}
					}
				},
				syn::Item::Type(t) if export_status(&t.attrs) == ExportStatus::Export => {
					if let syn::Visibility::Public(_) = t.vis {
						declared.insert(t.ident.clone(), DeclType::StructImported { generics: &t.generics });
					}
				},
				syn::Item::Enum(e) => {
					if let syn::Visibility::Public(_) = e.vis {
						match export_status(&e.attrs) {
							ExportStatus::Export if is_enum_opaque(e) => { declared.insert(e.ident.clone(), DeclType::EnumIgnored { generics: &e.generics }); },
							ExportStatus::Export => { declared.insert(e.ident.clone(), DeclType::MirroredEnum); },
							ExportStatus::NotImplementable => panic!("(C-not implementable) should only appear on traits!"),
							_ => continue,
						}
					}
				},
				syn::Item::Trait(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						declared.insert(t.ident.clone(), DeclType::Trait(t));
					}
				},
				syn::Item::Mod(m) => {
					priv_modules.insert(m.ident.clone());
				},
				_ => {},
			}
		}

		Self { crate_name, library, module_path, imports, declared, priv_modules }
	}

	pub fn maybe_resolve_ident(&self, id: &syn::Ident) -> Option<String> {
		if let Some((imp, _)) = self.imports.get(id) {
			Some(imp.clone())
		} else if self.declared.get(id).is_some() {
			Some(self.module_path.to_string() + "::" + &format!("{}", id))
		} else { None }
	}

	fn maybe_resolve_imported_path(&self, p: &syn::Path, generics: Option<&GenericTypes>) -> Option<String> {
		if let Some(gen_types) = generics {
			if let Some(resp) = gen_types.maybe_resolve_path(p) {
				return Some(resp.clone());
			}
		}

		let result = if p.leading_colon.is_some() {
			let mut res: String = p.segments.iter().enumerate().map(|(idx, seg)| {
				format!("{}{}", if idx == 0 { "" } else { "::" }, seg.ident)
			}).collect();
			let firstseg = p.segments.iter().next().unwrap();
			if !self.library.dependencies.contains(&firstseg.ident) {
				res = self.crate_name.to_owned() + "::" + &res;
			}
			Some(res)
		} else if let Some(id) = p.get_ident() {
			self.maybe_resolve_ident(id)
		} else if p.segments.len() == 1 {
			let seg = p.segments.iter().next().unwrap();
			self.maybe_resolve_ident(&seg.ident)
		} else {
			let mut seg_iter = p.segments.iter();
			let first_seg = seg_iter.next().unwrap();
			let remaining: String = seg_iter.map(|seg| {
				format!("::{}", seg.ident)
			}).collect();
			let first_seg_str = format!("{}", first_seg.ident);
			if let Some((imp, _)) = self.imports.get(&first_seg.ident) {
				if remaining != "" {
					Some(imp.clone() + &remaining)
				} else {
					Some(imp.clone())
				}
			} else if let Some(_) = self.priv_modules.get(&first_seg.ident) {
				Some(format!("{}::{}{}", self.module_path, first_seg.ident, remaining))
			} else if first_seg_is_stdlib(&first_seg_str) || self.library.dependencies.contains(&first_seg.ident) {
				Some(first_seg_str + &remaining)
			} else if first_seg_str == "crate" {
				Some(self.crate_name.to_owned() + &remaining)
			} else if self.library.modules.get(&format!("{}::{}", self.module_path, first_seg.ident)).is_some() {
				Some(format!("{}::{}{}", self.module_path, first_seg.ident, remaining))
			} else { None }
		};
		// We're only set up to handle `Vec` imported via the prelude, but its often imported
		// via the alloc stdlib crate, so map it here. Similarly, canonicalize the various paths
		// by which `BTreeMap` may be imported.
		if result.as_ref().map(|s| s.as_str()) == Some("alloc::vec::Vec") {
			Some("Vec".to_string())
		} else if result.as_ref().map(|s| s.as_str()) == Some("alloc::collections::BTreeMap") ||
				result.as_ref().map(|s| s.as_str()) == Some("std::collections::BTreeMap") ||
				result.as_ref().map(|s| s.as_str()) == Some("alloc::collections::btree_map::BTreeMap") {
			Some("BTreeMap".to_string())
		} else {
			result
		}
	}

	pub fn maybe_resolve_path(&self, p: &syn::Path, generics: Option<&GenericTypes>) -> Option<String> {
		self.maybe_resolve_imported_path(p, generics).map(|mut path| {
			// Items publicly re-exported from private modules are declared in the re-exporting
			// module as far as we're concerned (see hoist_private_reexports)
			path = self.library.unhoisted_path(path);
			if path == "core::ops::Deref" || path == "core::ops::DerefMut" {
				let last_seg = p.segments.last().unwrap();
				if let syn::PathArguments::AngleBracketed(args) = &last_seg.arguments {
					assert_eq!(args.args.len(), 1);
					if let syn::GenericArgument::Binding(binding) = &args.args[0] {
						if let syn::Type::Path(p) = &binding.ty {
							if let Some(inner_ty) = self.maybe_resolve_path(&p.path, generics) {
								let mut module_riter = inner_ty.rsplitn(2, "::");
								let ty_ident = module_riter.next().unwrap();
								let module_name = module_riter.next().unwrap();
								let module = self.library.modules.get(module_name).unwrap();
								for item in module.items.iter() {
									match item {
										syn::Item::Trait(t) => {
											if t.ident == ty_ident {
												path = inner_ty;
												break;
											}
										},
										_ => {}
									}
								}
							}
						} else { unimplemented!(); }
					} else { unimplemented!(); }
				}
			}
			loop {
				// Now that we've resolved the path to the path as-imported, check whether the path
				// is actually a pub(.*) use statement and map it to the real path.
				let path_tmp = path.clone();
				let crate_name = path_tmp.splitn(2, "::").next().unwrap();
				let mut module_part_iter = path_tmp.split("::");
				let mut pos = module_part_iter.next().unwrap().len();
				while let Some(obj) = module_part_iter.next() {
					let module_path = &path_tmp[..pos];
					pos += 2 + obj.len();

					if let Some(m) = self.library.modules.get(module_path) {
						for item in m.items.iter() {
							if let syn::Item::Use(syn::ItemUse { vis, tree, .. }) = item {
								match vis {
									syn::Visibility::Public(_)|
									syn::Visibility::Crate(_)|
									syn::Visibility::Restricted(_) => {
										Self::walk_use_intern(crate_name, module_path,
											&self.library.dependencies, tree, "",
											syn::punctuated::Punctuated::new(), &mut |ident, (use_path, _)| {
												if format!("{}", ident) == obj {
													path = use_path;
												}
										});
									},
									syn::Visibility::Inherited => {},
								}
							} else if let syn::Item::ExternCrate(syn::ItemExternCrate { vis, ident, rename, .. }) = item {
								match vis {
									syn::Visibility::Public(_)|
									syn::Visibility::Crate(_)|
									syn::Visibility::Restricted(_) => {
										if let Some((_, ident)) = rename {
											if ident != obj { continue; }
										} else {
											if ident != obj { continue; }
										}

										path = format!("{}", ident) + &path_tmp[pos..];
									},
									syn::Visibility::Inherited => {},
								}
							}
						}
					}
				}
				break;
			}
			self.library.unhoisted_path(path)
		})
	}

	/// Map all the Paths in a Type into absolute paths given a set of imports (generated via process_use_intern)
	pub fn resolve_imported_refs(&self, mut ty: syn::Type) -> syn::Type {
		match &mut ty {
			syn::Type::Path(p) => {
				if p.path.segments.len() != 1 { unimplemented!(); }
				let mut args = p.path.segments[0].arguments.clone();
				if let syn::PathArguments::AngleBracketed(ref mut generics) = &mut args {
					for arg in generics.args.iter_mut() {
						if let syn::GenericArgument::Type(ref mut t) = arg {
							*t = self.resolve_imported_refs(t.clone());
						}
					}
				}
				if let Some((_, newpath)) = self.imports.get(single_ident_generic_path_to_ident(&p.path).unwrap()) {
					p.path = newpath.clone();
				}
				p.path.segments[0].arguments = args;
			},
			syn::Type::Reference(r) => {
				r.elem = Box::new(self.resolve_imported_refs((*r.elem).clone()));
			},
			syn::Type::Slice(s) => {
				s.elem = Box::new(self.resolve_imported_refs((*s.elem).clone()));
			},
			syn::Type::Tuple(t) => {
				for e in t.elems.iter_mut() {
					*e = self.resolve_imported_refs(e.clone());
				}
			},
			_ => unimplemented!(),
		}
		ty
	}
}

// The modules of the library are walked in map order to decide what is mapped (and who wins a
// name two items would share), so if we use the default hashing the output gets reordered on each
// genbindings run. Instead, we use SipHasher (which defaults to 0-keys) so that the order is
// stable across runs. It is deprecated, but the "replacement" doesn't actually accomplish the
// same goals, so we just ignore it.
#[allow(deprecated)]
pub type NonRandomHash = hash::BuildHasherDefault<hash::SipHasher>;

/// A public module
pub struct ASTModule {
	pub attrs: Vec<syn::Attribute>,
	pub items: Vec<syn::Item>,
	pub submods: Vec<String>,
}
/// A struct containing the syn::File AST for each file in the crate.
pub struct FullLibraryAST {
	pub modules: HashMap<String, ASTModule, NonRandomHash>,
	pub dependencies: HashSet<syn::Ident>,
	/// Private modules whose publicly re-exported items were hoisted into the re-exporting
	/// (parent) module, see `hoist_private_reexports`. Maps the private module's path to its
	/// parent's, so that paths naming items through the private module resolve to where the
	/// items are now declared. Also maps the original paths of individual types hoisted into
	/// a sibling module to their new paths, see `hoist_sibling_reexports`.
	pub hoisted_mods: HashMap<String, String>,
}

/// Collects the names a use tree imports from the private module `priv_mod` of the current
/// module, if it is of the form `[self::]priv_mod::{Name, ..}` (returning false for anything
/// else).
fn reexported_names(tree: &syn::UseTree, priv_mod: &syn::Ident, names: &mut Vec<String>) -> bool {
	fn leaves(tree: &syn::UseTree, names: &mut Vec<String>) -> bool {
		match tree {
			syn::UseTree::Name(n) => { names.push(format!("{}", n.ident)); true },
			syn::UseTree::Group(g) => g.items.iter().all(|t| leaves(t, names)),
			// Renames and re-exports of items in nested modules are not hoisted, nor are
			// glob re-exports (which upstream uses to switch between whole implementation
			// modules by cfg, eg `hash_tables`, rather than to export individual items)
			syn::UseTree::Rename(_)|syn::UseTree::Path(_)|syn::UseTree::Glob(_) => false,
		}
	}
	match tree {
		syn::UseTree::Path(p) if p.ident == "self" => reexported_names(&p.tree, priv_mod, names),
		syn::UseTree::Path(p) if p.ident == *priv_mod => leaves(&p.tree, names),
		_ => false,
	}
}

/// The identifier a (nameable) item declares, if any.
fn item_decl_ident(item: &syn::Item) -> Option<&syn::Ident> {
	match item {
		syn::Item::Struct(s) => Some(&s.ident),
		syn::Item::Enum(e) => Some(&e.ident),
		syn::Item::Trait(t) => Some(&t.ident),
		syn::Item::Type(t) => Some(&t.ident),
		syn::Item::Fn(f) => Some(&f.sig.ident),
		syn::Item::Const(c) => Some(&c.ident),
		syn::Item::Static(s) => Some(&s.ident),
		syn::Item::Union(u) => Some(&u.ident),
		syn::Item::Mod(m) => Some(&m.ident),
		_ => None,
	}
}

fn item_vis_mut(item: &mut syn::Item) -> Option<&mut syn::Visibility> {
	match item {
		syn::Item::Struct(s) => Some(&mut s.vis),
		syn::Item::Enum(e) => Some(&mut e.vis),
		syn::Item::Trait(t) => Some(&mut t.vis),
		syn::Item::Type(t) => Some(&mut t.vis),
		syn::Item::Fn(f) => Some(&mut f.vis),
		syn::Item::Const(c) => Some(&mut c.vis),
		syn::Item::Static(s) => Some(&mut s.vis),
		syn::Item::Union(u) => Some(&mut u.vis),
		syn::Item::Mod(m) => Some(&mut m.vis),
		syn::Item::Use(u) => Some(&mut u.vis),
		_ => None,
	}
}

/// Items which a module publicly re-exports from one of its own private (inline) modules -
/// `mod manager; pub use manager::{LiquidityManager, ..};` - are part of the module's public
/// API, but the module they are defined in cannot be named by downstream code (ie by the
/// generated bindings). Because we otherwise ignore everything declared in private modules,
/// we hoist the contents of such private modules into the re-exporting module here, as if the
/// re-exported items were declared there to begin with: the re-exported items stay public,
/// while everything else which was public in the private module is demoted to `pub(crate)`
/// (so that it is not mapped). The (now-empty) private module is left in place so that paths
/// through it still resolve, see `FullLibraryAST::hoisted_mods`.
///
/// Private modules with items whose names collide with the parent's (or with `use super::`
/// imports, which would change meaning) are left alone.
fn hoist_private_reexports(module: &str, items: &mut Vec<syn::Item>, hoisted_mods: &mut HashMap<String, String>) {
	let mut reexports: Vec<(syn::Ident, Vec<String>)> = Vec::new();
	for item in items.iter() {
		if let syn::Item::Mod(m) = item {
			if m.content.is_none() || export_status(&m.attrs) != ExportStatus::Export { continue; }
			if let syn::Visibility::Public(_) = m.vis { continue; }
			let mut names = Vec::new();
			for use_item in items.iter() {
				if let syn::Item::Use(u) = use_item {
					if let syn::Visibility::Public(_) = u.vis {} else { continue; }
					if u.leading_colon.is_some() || export_status(&u.attrs) != ExportStatus::Export { continue; }
					let mut these = Vec::new();
					if reexported_names(&u.tree, &m.ident, &mut these) { names.extend(these); }
				}
			}
			if !names.is_empty() { reexports.push((m.ident.clone(), names)); }
		}
	}
	for (mod_ident, names) in reexports {
		let mod_idx = items.iter().position(|item| if let syn::Item::Mod(m) = item { m.ident == mod_ident } else { false }).unwrap();
		let collides = {
			let priv_items = if let syn::Item::Mod(m) = &items[mod_idx] { &m.content.as_ref().unwrap().1 } else { unreachable!() };
			priv_items.iter().any(|priv_item| {
				if let syn::Item::Use(u) = priv_item {
					if let syn::UseTree::Path(p) = &u.tree { if p.ident == "super" { return true; } }
				}
				match item_decl_ident(priv_item) {
					Some(id) => items.iter().any(|item| item_decl_ident(item) == Some(id)),
					None => false,
				}
			})
		};
		if collides {
			eprintln!("Not hoisting the public re-exports of private module {}::{} as its contents would conflict with its parent's", module, mod_ident);
			continue;
		}
		let mut priv_items = if let syn::Item::Mod(m) = &mut items[mod_idx] {
			core::mem::replace(&mut m.content.as_mut().unwrap().1, Vec::new())
		} else { unreachable!() };
		for priv_item in priv_items.iter_mut() {
			let reexported = match item_decl_ident(priv_item) {
				Some(id) => if let syn::Item::Mod(_) = priv_item { false } else { names.iter().any(|n| id == n) },
				None => false,
			};
			if !reexported {
				if let Some(vis) = item_vis_mut(priv_item) {
					if let syn::Visibility::Public(_) = vis {
						*vis = syn::Visibility::Crate(syn::VisCrate { crate_token: syn::Token![crate](Span::call_site()) });
					}
				}
			}
		}
		// Drop the re-exports themselves (now that the items are declared here)
		items.retain(|item| if let syn::Item::Use(u) = item {
			if let syn::Visibility::Public(_) = u.vis {
				u.leading_colon.is_some() || !reexported_names(&u.tree, &mod_ident, &mut Vec::new())
			} else { true }
		} else { true });
		let mod_idx = items.iter().position(|item| if let syn::Item::Mod(m) = item { m.ident == mod_ident } else { false }).unwrap();
		let tail = items.split_off(mod_idx + 1);
		items.extend(priv_items);
		items.extend(tail);
		eprintln!("Mapping the items {} publicly re-exports from its private module {} as if they were declared in it", module, mod_ident);
		hoisted_mods.insert(format!("{}::{}", module, mod_ident), module.to_owned());
	}
}

/// Like `hoist_private_reexports`, for a public module which re-exports types declared in a
/// private sibling module - `pub(crate) mod peer_state; pub mod service { pub use
/// super::peer_state::PaymentMethod; }`. As the private module is not the re-exporting
/// module's own, only the re-exported structs and enums themselves are moved into the
/// re-exporting module, along with their impl blocks (which are thus resolved with the
/// re-exporting module's imports; derived impls are written with absolute paths and do not
/// care). `items` are the items of the module containing both modules.
fn hoist_sibling_reexports(module: &str, items: &mut Vec<syn::Item>, hoisted: &mut HashMap<String, String>) {
	let priv_mods: Vec<syn::Ident> = items.iter().filter_map(|item| if let syn::Item::Mod(m) = item {
		if m.content.is_none() || export_status(&m.attrs) != ExportStatus::Export { return None; }
		if let syn::Visibility::Public(_) = m.vis { None } else { Some(m.ident.clone()) }
	} else { None }).collect();
	// (re-exporting module, private module, re-exported names)
	let mut reexports: Vec<(syn::Ident, syn::Ident, Vec<String>)> = Vec::new();
	for item in items.iter() {
		let child = if let syn::Item::Mod(m) = item { m } else { continue; };
		if let syn::Visibility::Public(_) = child.vis {} else { continue; }
		if export_status(&child.attrs) != ExportStatus::Export { continue; }
		let child_items = if let Some((_, child_items)) = &child.content { child_items } else { continue; };
		for child_item in child_items.iter() {
			let u = if let syn::Item::Use(u) = child_item { u } else { continue; };
			if let syn::Visibility::Public(_) = u.vis {} else { continue; }
			if u.leading_colon.is_some() || export_status(&u.attrs) != ExportStatus::Export { continue; }
			let super_tree = match &u.tree { syn::UseTree::Path(p) if p.ident == "super" => &*p.tree, _ => continue };
			for priv_mod in priv_mods.iter() {
				let mut names = Vec::new();
				if reexported_names(super_tree, priv_mod, &mut names) && !names.is_empty() {
					reexports.push((child.ident.clone(), priv_mod.clone(), names));
				}
			}
		}
	}
	for (child_ident, priv_ident, names) in reexports {
		let is_named_type = |item: &syn::Item, name: &String| match item {
			syn::Item::Struct(s) => s.ident == name && matches!(s.vis, syn::Visibility::Public(_)),
			syn::Item::Enum(e) => e.ident == name && matches!(e.vis, syn::Visibility::Public(_)),
			_ => false,
		};
		let impl_for = |item: &syn::Item, name: &String| if let syn::Item::Impl(i) = item {
			if let syn::Type::Path(p) = &*i.self_ty {
				p.qself.is_none() && p.path.segments.len() == 1 && p.path.segments[0].ident == name
			} else { false }
		} else { false };
		let mod_items = |items: &Vec<syn::Item>, ident: &syn::Ident| items.iter().position(|item|
			if let syn::Item::Mod(m) = item { m.ident == *ident } else { false }).unwrap();
		let priv_idx = mod_items(items, &priv_ident);
		let child_idx = mod_items(items, &child_ident);
		let movable = {
			let priv_items = if let syn::Item::Mod(m) = &items[priv_idx] { &m.content.as_ref().unwrap().1 } else { unreachable!() };
			let child_items = if let syn::Item::Mod(m) = &items[child_idx] { &m.content.as_ref().unwrap().1 } else { unreachable!() };
			names.iter().all(|name| priv_items.iter().any(|item| is_named_type(item, name)) &&
				!child_items.iter().any(|item| item_decl_ident(item).map(|id| id == name).unwrap_or(false)))
		};
		if !movable {
			eprintln!("Not hoisting the public re-exports of private module {}::{} in {}::{} as they are not all types (or would conflict)", module, priv_ident, module, child_ident);
			continue;
		}
		let mut moved = Vec::new();
		if let syn::Item::Mod(m) = &mut items[priv_idx] {
			let priv_items = &mut m.content.as_mut().unwrap().1;
			let mut kept = Vec::with_capacity(priv_items.len());
			for item in priv_items.drain(..) {
				if names.iter().any(|name| is_named_type(&item, name) || impl_for(&item, name)) {
					moved.push(item);
				} else {
					kept.push(item);
				}
			}
			*priv_items = kept;
		}
		if let syn::Item::Mod(m) = &mut items[child_idx] {
			let child_items = &mut m.content.as_mut().unwrap().1;
			// Drop the re-exports themselves (now that the types are declared here)
			child_items.retain(|item| if let syn::Item::Use(u) = item {
				if let (syn::Visibility::Public(_), syn::UseTree::Path(p)) = (&u.vis, &u.tree) {
					!(p.ident == "super" && reexported_names(&p.tree, &priv_ident, &mut Vec::new()))
				} else { true }
			} else { true });
			child_items.extend(moved);
		}
		for name in names {
			eprintln!("Mapping {} which {}::{} publicly re-exports from the private module {}::{} as if it were declared in it", name, module, child_ident, module, priv_ident);
			hoisted.insert(format!("{}::{}::{}", module, priv_ident, name), format!("{}::{}::{}", module, child_ident, name));
		}
	}
}

impl FullLibraryAST {
	/// Maps a path naming an item through a hoisted private module (see
	/// `hoist_private_reexports`), or a hoisted item itself (see `hoist_sibling_reexports`),
	/// to the path the item was hoisted to.
	pub fn unhoisted_path(&self, path: String) -> String {
		for (hoisted, new_path) in self.hoisted_mods.iter() {
			if path.starts_with(hoisted.as_str()) && (path.len() == hoisted.len() || path[hoisted.len()..].starts_with("::")) {
				// (Private modules themselves are still where they were)
				if path.len() == hoisted.len() && self.modules.contains_key(new_path) { continue; }
				return format!("{}{}", new_path, &path[hoisted.len()..]);
			}
		}
		path
	}

	fn load_module(&mut self, module: String, attrs: Vec<syn::Attribute>, mut items: Vec<syn::Item>) {
		if module != "" {
			hoist_private_reexports(&module, &mut items, &mut self.hoisted_mods);
			hoist_sibling_reexports(&module, &mut items, &mut self.hoisted_mods);
		}
		let mut non_mod_items = Vec::with_capacity(items.len());
		let mut submods = Vec::with_capacity(items.len());
		for item in items.drain(..) {
			match item {
				syn::Item::Mod(m) if m.content.is_some() => {
					if export_status(&m.attrs) == ExportStatus::Export {
						if let syn::Visibility::Public(_) = m.vis {
							let modident = format!("{}", m.ident);
							let modname = if module != "" {
								module.clone() + "::" + &modident
							} else {
								self.dependencies.insert(m.ident);
								modident.clone()
							};
							self.load_module(modname, m.attrs, m.content.unwrap().1);
							submods.push(modident);
						} else {
							non_mod_items.push(syn::Item::Mod(m));
						}
					}
				},
				syn::Item::Mod(_) => panic!("--pretty=expanded output should never have non-body modules"),
				syn::Item::ExternCrate(c) => {
					if export_status(&c.attrs) == ExportStatus::Export {
						self.dependencies.insert(c.ident.clone());
					}
					non_mod_items.push(syn::Item::ExternCrate(c));
				},
				_ => { non_mod_items.push(item); }
			}
		}
		self.modules.insert(module, ASTModule { attrs, items: non_mod_items, submods });
	}

	pub fn load_lib(lib: syn::File) -> Self {
		assert_eq!(export_status(&lib.attrs), ExportStatus::Export);
		let mut res = Self { modules: HashMap::default(), dependencies: HashSet::new(), hoisted_mods: HashMap::new() };
		res.load_module("".to_owned(), lib.attrs, lib.items);
		res
	}
}

/// Top-level struct tracking what the first passes over the crate(s) learned about them.
pub struct CrateTypes<'a> {
	/// The public, exported traits which can be mapped (ie excluding those with a supertrait
	/// which cannot be)
	pub traits: HashMap<String, &'a syn::ItemTrait>,
	/// Aliases from paths to some other (non-path, or primitive) Type
	pub type_aliases: HashMap<String, syn::Type>,
	/// Value is an alias to Key (maybe with some generics)
	pub reverse_alias_map: HashMap<String, Vec<(String, syn::PathArguments)>>,
	/// Set of types which are clonable, as `crate::`-prefixed paths
	clonable_types: RefCell<HashSet<String>>,
	/// Set of traits for which the crate provides a blanket implementation for any type which
	/// derefs to an implementation of the trait.
	deref_impld_traits: RefCell<HashSet<String>>,
	/// Key impls Value
	pub trait_impls: HashMap<String, Vec<String>>,
	/// Value impls Key
	pub traits_impld: HashMap<String, Vec<String>>,
	/// The full set of modules in the crate(s)
	pub lib_ast: &'a FullLibraryAST,
}

impl<'a> CrateTypes<'a> {
	pub fn new(libast: &'a FullLibraryAST) -> Self {
		CrateTypes {
			traits: HashMap::new(),
			type_aliases: HashMap::new(), reverse_alias_map: HashMap::new(),
			clonable_types: RefCell::new(HashSet::new()),
			deref_impld_traits: RefCell::new(HashSet::new()),
			trait_impls: HashMap::new(), traits_impld: HashMap::new(),
			lib_ast: &libast,
		}
	}
	pub fn set_clonable(&self, object: String) {
		self.clonable_types.borrow_mut().insert(object);
	}
	pub fn set_deref_impld(&self, trait_path: String) {
		self.deref_impld_traits.borrow_mut().insert(trait_path);
	}
	pub fn is_deref_impld(&self, trait_path: &str) -> bool {
		self.deref_impld_traits.borrow().contains(trait_path)
	}
	pub fn is_clonable(&self, object: &str) -> bool {
		self.clonable_types.borrow().contains(object)
	}
}

/// For an inherent impl block on a generic struct (`impl<W: Bound> Struct<W>`), returns the
/// struct's ident and, per type-parameter position of the struct, the bounds the impl places
/// on the parameter substituted there (inline and in the where clause). Used to infer the
/// bounds of parameters the struct itself leaves unbounded (eg `SyncFundingBuilder<W>`).
pub fn impl_param_bounds<'a>(i: &'a syn::ItemImpl) -> Option<(String, Vec<(usize, Vec<&'a syn::TypeParamBound>)>)> {
	if i.trait_.is_some() { return None; }
	let p = if let syn::Type::Path(p) = &*i.self_ty { p } else { return None };
	let seg = p.path.segments.last()?;
	let args = if let syn::PathArguments::AngleBracketed(a) = &seg.arguments { a } else { return None };
	let mut res = Vec::new();
	let mut type_idx = 0;
	for arg in args.args.iter() {
		match arg {
			syn::GenericArgument::Type(syn::Type::Path(ap)) => {
				if let Some(id) = ap.path.get_ident() {
					let param = i.generics.params.iter().find_map(|gp|
						if let syn::GenericParam::Type(tp) = gp { if tp.ident == *id { Some(tp) } else { None } } else { None });
					if let Some(tp) = param {
						let mut bounds: Vec<&syn::TypeParamBound> = tp.bounds.iter().collect();
						if let Some(wc) = &i.generics.where_clause {
							for pred in wc.predicates.iter() {
								if let syn::WherePredicate::Type(t) = pred {
									if let syn::Type::Path(bp) = &t.bounded_ty {
										if bp.path.get_ident() == Some(id) { bounds.extend(t.bounds.iter()); }
									}
								}
							}
						}
						if !bounds.is_empty() { res.push((type_idx, bounds)); }
					}
				}
				type_idx += 1;
			},
			syn::GenericArgument::Type(_) => { type_idx += 1; },
			_ => {},
		}
	}
	Some((format!("{}", seg.ident), res))
}

/// The values of well-known constants used as array lengths in the mapped code (eg
/// `[u8; PUBLIC_KEY_SIZE]`), which are defined in dependencies rather than the mapped crates
/// and so cannot be read from the AST.
pub fn well_known_array_len_const(path: &str) -> Option<&'static str> {
	match path {
		"bitcoin::secp256k1::constants::PUBLIC_KEY_SIZE"|"secp256k1::constants::PUBLIC_KEY_SIZE" => Some("33"),
		"bitcoin::secp256k1::constants::SECRET_KEY_SIZE"|"secp256k1::constants::SECRET_KEY_SIZE" => Some("32"),
		"bitcoin::secp256k1::constants::MESSAGE_SIZE"|"secp256k1::constants::MESSAGE_SIZE" => Some("32"),
		"bitcoin::secp256k1::constants::SCHNORR_PUBLIC_KEY_SIZE"|"secp256k1::constants::SCHNORR_PUBLIC_KEY_SIZE" => Some("32"),
		"bitcoin::secp256k1::constants::SCHNORR_SIGNATURE_SIZE"|"secp256k1::constants::SCHNORR_SIGNATURE_SIZE" => Some("64"),
		"bitcoin::secp256k1::constants::COMPACT_SIGNATURE_SIZE"|"secp256k1::constants::COMPACT_SIGNATURE_SIZE" => Some("64"),
		_ => None,
	}
}
