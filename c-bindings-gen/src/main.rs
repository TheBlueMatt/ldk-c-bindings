// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Converts a rust crate (rust-lightning, macro-expanded into a single file read from stdin)
//! into a rust crate containing uniffi-exported wrappers around it, from which uniffi generates
//! bindings for Kotlin, Swift, Python and other languages.
//!
//! This file loads the crate's AST and walks it to build the crate-wide tables in [`CrateTypes`]
//! (which traits and aliases exist, which types implement which traits and which are `Clone`).
//! The mapping itself - deciding how each item is exported and writing the wrappers - happens in
//! `uniffi_gen.rs`.

use std::collections::hash_map;
use std::env;
use std::io::Read;
use std::process;

mod types;
mod blocks;
mod uniffi_gen;
mod uniffi_mono;
use types::*;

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

/// Walk the FullLibraryAST, noting the traits which are blanket-implemented for anything which
/// derefs to an implementation of them.
fn walk_ast_second_pass<'a>(ast_storage: &'a FullLibraryAST, crate_types: &CrateTypes<'a>) {
	for (module, astmod) in ast_storage.modules.iter() {
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let ASTModule { ref attrs, ref items, .. } = astmod;
		assert_eq!(export_status(&attrs), ExportStatus::Export);

		let import_resolver = ImportResolver::new(orig_crate, ast_storage, module, items);

		for item in items.iter() {
			match item {
				syn::Item::Impl(i) => {
					match export_status(&i.attrs) {
						ExportStatus::Export => {},
						ExportStatus::NoExport|ExportStatus::TestOnly => continue,
						ExportStatus::NotImplementable => panic!("(C-not implementable) must only appear on traits"),
					}
					// Detect blanket implementations of a trait for any type which derefs to an
					// implementation of the trait. When one exists, the adapter structs we
					// generate for the trait get their implementation of it via the blanket impl
					// (through their `Deref` to the `*AdapterRef` type), so we must not generate
					// our own (conflicting) implementation.
					if let Some(trait_path) = i.trait_.as_ref() {
						if let &syn::Type::Path(ref p) = &*i.self_ty {
							if let Some(self_ident) = p.path.get_ident() {
								let self_is_generic_param = i.generics.params.iter().any(|param|
									if let syn::GenericParam::Type(t) = param { t.ident == *self_ident } else { false });
								if self_is_generic_param && blanket_derefs_to_impl(i, self_ident, &trait_path.1) {
									if let Some(resolved_trait) = import_resolver.maybe_resolve_path(&trait_path.1) {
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

/// Notes which trait the given impl block implements for which type, in
/// `CrateTypes::trait_impls` and `CrateTypes::traits_impld`.
fn note_trait_impl(i: &syn::ItemImpl, import_resolver: &ImportResolver, crate_types: &mut CrateTypes) {
	if let &syn::Type::Path(ref p) = &*i.self_ty {
		if let Some(trait_path) = i.trait_.as_ref() {
			if let Some(tp) = import_resolver.maybe_resolve_path(&trait_path.1) {
				if let Some(sp) = import_resolver.maybe_resolve_path(&p.path) {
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
}

/// Notes the trait impls found in a private module (and its submodules). Nothing declared in
/// one is mapped, but the types it implements traits for may be.
fn walk_private_mod<'a>(ast_storage: &'a FullLibraryAST, orig_crate: &str, module: String, items: &'a syn::ItemMod, crate_types: &mut CrateTypes<'a>) {
	let import_resolver = ImportResolver::new(orig_crate, ast_storage, &module, &items.content.as_ref().unwrap().1);
	for item in items.content.as_ref().unwrap().1.iter() {
		match item {
			syn::Item::Mod(m) => walk_private_mod(ast_storage, orig_crate, format!("{}::{}", module, m.ident), m, crate_types),
			syn::Item::Impl(i) => note_trait_impl(i, &import_resolver, crate_types),
			_ => {},
		}
	}
}

/// Walk the FullLibraryAST, noting the traits and type aliases it declares, which types
/// implement which traits and which are `Clone`, in CrateTypes.
fn walk_ast_first_pass<'a>(ast_storage: &'a FullLibraryAST, crate_types: &mut CrateTypes<'a>) {
	for (module, astmod) in ast_storage.modules.iter() {
		let ASTModule { ref attrs, ref items, submods: _ } = astmod;
		assert_eq!(export_status(&attrs), ExportStatus::Export);
		let orig_crate = module.splitn(2, "::").next().unwrap();
		let import_resolver = ImportResolver::new(orig_crate, ast_storage, module, items);

		for item in items.iter() {
			match item {
				syn::Item::Trait(t) => {
					if let syn::Visibility::Public(_) = t.vis {
						match export_status(&t.attrs) {
							ExportStatus::Export|ExportStatus::NotImplementable => {},
							ExportStatus::NoExport|ExportStatus::TestOnly => continue,
						}
						let trait_path = format!("{}::{}", module, t.ident);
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
							match import_resolver.maybe_resolve_path(&p.path).as_deref() {
								Some("u8")|Some("u16")|Some("u32")|Some("u64")|Some("u128")|Some("usize")|
								Some("i8")|Some("i16")|Some("i32")|Some("i64")|Some("f32")|Some("f64")|Some("bool") => true,
								_ => false,
							}
						} else { false };
						match &*t.ty {
							syn::Type::Path(p) if !aliases_primitive => {
								let args_obj = p.path.segments.last().unwrap().arguments.clone();
								match crate_types.reverse_alias_map.entry(import_resolver.maybe_resolve_path(&p.path).unwrap()) {
									hash_map::Entry::Occupied(mut e) => { e.get_mut().push((type_path.clone(), args_obj)); },
									hash_map::Entry::Vacant(e) => { e.insert(vec![(type_path.clone(), args_obj)]); },
								}
							},
							_ => {
								crate_types.type_aliases.insert(type_path, import_resolver.resolve_imported_refs((*t.ty).clone()));
							}
						}
					}
				},
				syn::Item::Impl(i) => {
					if let &syn::Type::Path(ref p) = &*i.self_ty {
						if let Some(trait_path) = i.trait_.as_ref() {
							if path_matches_nongeneric(&trait_path.1, &["core", "clone", "Clone"]) ||
							   path_matches_nongeneric(&trait_path.1, &["Clone"]) {
								if let Some(full_path) = import_resolver.maybe_resolve_path(&p.path) {
									crate_types.set_clonable("crate::".to_owned() + &full_path);
								}
							}
						}
					}
					note_trait_impl(i, &import_resolver, crate_types);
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
		let module = path.rsplitn(2, "::").nth(1).unwrap();
		let import_resolver = ImportResolver::new(module.splitn(2, "::").next().unwrap(), ast_storage,
			module, &ast_storage.modules.get(module).unwrap().items);
		let mut mappable = true;
		let supertraits = if t.colon_token.is_some() { Some(t.supertraits.iter()) } else { None };
		for st in supertraits.into_iter().flatten() {
			match st {
				syn::TypeParamBound::Trait(supertrait) => {
					if supertrait.paren_token.is_some() || supertrait.lifetimes.is_some() {
						unimplemented!();
					}
					// First try to resolve path to find in-crate traits, but if that doesn't work
					// assume its a prelude trait (eg Clone, etc) and just use the single ident.
					let (resolved, ident) = if let Some(resolved) = import_resolver.maybe_resolve_path(&supertrait.path) {
						(resolved, &supertrait.path.segments.last().unwrap().ident)
					} else if let Some(ident) = supertrait.path.get_ident() {
						(format!("{}", ident), ident)
					} else {
						panic!("Supertrait unresolvable and not single-ident");
					};
					let handled = crate_types.traits.contains_key(&resolved) || resolved == "lightning::util::ser::Writeable" ||
						match &format!("{}", ident) as &str {
							"Clone"|"Eq"|"PartialEq"|"Hash"|"Debug"|"Send"|"Sync"|"Sized"|"Default"|"Copy"|"PartialOrd"|"Ord" => true,
							_ => false,
						};
					if !handled { mappable = false; }
				},
				syn::TypeParamBound::Lifetime(_) => unimplemented!(),
			}
		}
		if !mappable { sealed.push(path.clone()); }
	}
	for path in sealed {
		eprintln!("Not mapping trait {} as it has a supertrait which cannot be mapped", path);
		crate_types.traits.remove(&path);
	}

	// Aliases of clonable generic structs are clonable
	let alias_clonables: Vec<String> = crate_types.reverse_alias_map.iter().filter(|(real, _)| crate_types.is_clonable(&format!("crate::{}", real)))
		.flat_map(|(_, aliases)| aliases.iter().map(|(alias, _)| format!("crate::{}", alias))).collect();
	for alias in alias_clonables { crate_types.set_clonable(alias); }
}

fn main() {
	let args: Vec<String> = env::args().collect();
	if args.len() != 2 {
		eprintln!("Usage: {} path/to/lightning-uniffi/src/ < expanded-crate-source.rs", args.get(0).map(|s| s.as_str()).unwrap_or("c-bindings-gen"));
		process::exit(1);
	}

	// First parse the full crate's ASTs, caching them so that we can hold references to the AST
	// objects in other datastructures:
	let mut lib_src = String::new();
	std::io::stdin().lock().read_to_string(&mut lib_src).unwrap();
	let lib_syntax = syn::parse_file(&lib_src).expect("Unable to parse file");
	let mut libast = FullLibraryAST::load_lib(lib_syntax);
	// ...have each concrete instantiation of a generic struct with lifetime parameters read as a
	// struct of its own (uniffi has no generics)...
	uniffi_mono::monomorphize(&mut libast);
	let libast = libast;

	// ...then walk the ASTs tracking the traits, aliases, trait impls and clonable types they
	// contain...
	let mut libtypes = CrateTypes::new(&libast);
	walk_ast_first_pass(&libast, &mut libtypes);

	// ... and which traits are blanket-implemented for anything which derefs to an implementor...
	walk_ast_second_pass(&libast, &libtypes);

	// ... finally, decide how everything is mapped and write the uniffi-exported crate.
	let uniffi_types = uniffi_gen::walk_ast_uniffi(&libast, &libtypes);
	// (What cannot be mapped is marked as not exported to bindings upstream. Anything else which
	// turns out not to be mappable fails the generation, with nothing left behind.)
	fail_on(uniffi_gen::builder_style_offenders(&libast, &libtypes, &uniffi_types), BUILDER_STYLE_HELP, &args[1]);
	uniffi_gen::write_uniffi_crate(&libast, &libtypes, &uniffi_types, &args[1]);
	fail_on(uniffi_gen::builder_style_errors(), BUILDER_STYLE_HELP, &args[1]);
	fail_on(uniffi_gen::unmapped_errors(), UNMAPPED_HELP, &args[1]);
}

const BUILDER_STYLE_HELP: &str = "Objects are shared handles in bindings, so a builder-style method is mapped by running it on
a copy of the object's native value and storing the result back into the object, which takes
the type being `Clone`. For each of the above, either derive `Clone` on the type or mark the
method as not exported to bindings (\"This is not exported to bindings users as ...\" in its
documentation).";

const UNMAPPED_HELP: &str = "Each of the above is public API which cannot be mapped and is not marked as not exported to
bindings. What bindings leave out is decided upstream: either make the item mappable, or say
in its documentation that (and why) it is not exported (\"This is not exported to bindings
users as ...\").";

/// Fails the generation - listing every one of the given errors, with what to do about them,
/// and removing whatever was written to the output directory - if there are any
fn fail_on(errors: Vec<String>, help: &str, out_dir: &str) {
	if errors.is_empty() { return; }
	for error in errors.iter() {
		eprintln!("error: {}", error);
	}
	eprintln!();
	eprintln!("{}", help);
	eprintln!("{} error{} in total. No bindings were generated.", errors.len(), if errors.len() == 1 { "" } else { "s" });
	if let Ok(entries) = std::fs::read_dir(out_dir) {
		for entry in entries.flatten() {
			let path = entry.path();
			let _ = if path.is_dir() { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
		}
	}
	process::exit(1);
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The builder-style methods of types which are not `Clone` found in the given crate source
	fn offenders(src: &str) -> Vec<String> {
		let mut libast = FullLibraryAST::load_lib(syn::parse_file(src).unwrap());
		uniffi_mono::monomorphize(&mut libast);
		let mut libtypes = CrateTypes::new(&libast);
		walk_ast_first_pass(&libast, &mut libtypes);
		walk_ast_second_pass(&libast, &libtypes);
		let uniffi_types = uniffi_gen::walk_ast_uniffi(&libast, &libtypes);
		uniffi_gen::builder_style_offenders(&libast, &libtypes, &uniffi_types)
	}

	fn shape(name: &str, extra_items: &str, method_docs: &str) -> String {
		format!(r#"
pub mod lightning {{
	pub mod shapes {{
		pub struct {name} {{ items: Vec<u32> }}
		{extra_items}
		impl {name} {{
			pub fn new() -> Self {{ Self {{ items: Vec::new() }} }}
			{method_docs}
			pub fn with_item(mut self, item: u32) -> Self {{ self.items.push(item); self }}
			{method_docs}
			pub fn try_with_item(mut self, item: u32) -> Result<Self, ()> {{ self.items.push(item); Ok(self) }}
			pub fn push(&mut self, item: u32) {{ self.items.push(item); }}
			pub fn build(self) -> u32 {{ self.items.len() as u32 }}
		}}
	}}
}}"#, name = name, extra_items = extra_items, method_docs = method_docs)
	}

	#[test]
	fn builder_style_methods_need_clone() {
		// Every builder-style method of a type which is not Clone is an error (a method which
		// takes `self` and returns something else, or takes `&mut self`, is not)
		let found = offenders(&shape("NotCloneBuilder", "", ""));
		assert_eq!(found, vec![
			"`NotCloneBuilder::try_with_item` (in `lightning::shapes`) is a builder-style method (it takes `self` by value and returns `Self`) of a type which is not `Clone`".to_owned(),
			"`NotCloneBuilder::with_item` (in `lightning::shapes`) is a builder-style method (it takes `self` by value and returns `Self`) of a type which is not `Clone`".to_owned(),
		]);
		// ... unless the type is Clone ...
		let clone_impl = "impl Clone for CloneBuilder { fn clone(&self) -> Self { Self { items: self.items.clone() } } }";
		assert_eq!(offenders(&shape("CloneBuilder", clone_impl, "")), Vec::<String>::new());
		// ... or the methods are marked as not exported to bindings
		let marker = "/// This is not exported to bindings users as the builder cannot be copied.";
		assert_eq!(offenders(&shape("MarkedBuilder", "", marker)), Vec::<String>::new());
	}
}

#[cfg(test)]
mod strict_tests {
	use super::*;

	/// Generates bindings for the given crate source (into a directory which is removed again)
	/// and returns what could not be mapped without being marked or covered by a rule
	fn unmapped(src: &str, name: &str) -> Vec<String> {
		let mut libast = FullLibraryAST::load_lib(syn::parse_file(src).unwrap());
		uniffi_mono::monomorphize(&mut libast);
		let mut libtypes = CrateTypes::new(&libast);
		walk_ast_first_pass(&libast, &mut libtypes);
		walk_ast_second_pass(&libast, &libtypes);
		let uniffi_types = uniffi_gen::walk_ast_uniffi(&libast, &libtypes);
		let dir = std::env::temp_dir().join(format!("c-bindings-gen-test-{}-{}", process::id(), name)).join("src");
		std::fs::create_dir_all(&dir).unwrap();
		uniffi_gen::write_uniffi_crate(&libast, &libtypes, &uniffi_types, &format!("{}/", dir.display()));
		std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
		uniffi_gen::unmapped_errors()
	}

	/// Generates bindings for the given crate source and returns the generated sources (of all
	/// modules, one after the other) next to what could not be mapped
	fn generated(src: &str, name: &str) -> (String, Vec<String>) {
		let mut libast = FullLibraryAST::load_lib(syn::parse_file(src).unwrap());
		uniffi_mono::monomorphize(&mut libast);
		let mut libtypes = CrateTypes::new(&libast);
		walk_ast_first_pass(&libast, &mut libtypes);
		walk_ast_second_pass(&libast, &libtypes);
		let uniffi_types = uniffi_gen::walk_ast_uniffi(&libast, &libtypes);
		let dir = std::env::temp_dir().join(format!("c-bindings-gen-test-{}-{}", process::id(), name)).join("src");
		std::fs::create_dir_all(&dir).unwrap();
		uniffi_gen::write_uniffi_crate(&libast, &libtypes, &uniffi_types, &format!("{}/", dir.display()));
		fn read(dir: &std::path::Path, res: &mut String) {
			let mut entries: Vec<_> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()).collect();
			entries.sort();
			for path in entries {
				if path.is_dir() { read(&path, res); } else { res.push_str(&std::fs::read_to_string(&path).unwrap()); }
			}
		}
		let mut sources = String::new();
		read(&dir, &mut sources);
		std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
		(sources, uniffi_gen::unmapped_errors())
	}

	#[test]
	fn constants_are_exported_as_functions() {
		let src = |extra: &str| format!(r#"
pub mod lightning {{
	pub mod shapes {{
		/// How many there are
		pub const COUNT: u32 = 3;
		pub const NAME: &'static str = "shapes";
		pub const TAG: &[u8] = b"tag";
		pub const TAGGED: u8 = 1;
		/// This is not exported to bindings users as it is internal.
		pub const HIDDEN: u8 = 1;
		pub(crate) const INTERNAL: u8 = 1;
		pub static LIMIT: u64 = 7;
		pub struct Id(pub [u8; 4]);
		impl Id {{
			pub const LENGTH: usize = 4;
			const PRIVATE: usize = 4;
			pub fn new() -> Self {{ Self([0; 4]) }}
		}}
		pub fn tagged() -> u8 {{ 0 }}
		{extra}
	}}
	pub mod other {{
		pub const NAME: &'static str = "other";
	}}
}}"#, extra = extra);
		let (sources, errors) = generated(&src(""), "consts");
		assert_eq!(errors, Vec::<String>::new());
		for expected in [
			"/// How many there are\n///\n/// (The native constant `lightning::shapes::COUNT`, exported as a function returning its\n/// value.)\n#[uniffi::export]\npub fn count() -> u32 {\n\tlet mut ret = lightning::shapes::COUNT;\n\tret\n}",
			// (the same name in two modules: both are prefixed)
			"pub fn shapes_name() -> String {\n\tlet mut ret = lightning::shapes::NAME;",
			"pub fn other_name() -> String {\n\tlet mut ret = lightning::other::NAME;",
			"pub fn tag() -> Vec<u8> {",
			// (the name of another function: the constant is prefixed)
			"pub fn tagged() -> u8 {\n\tlet mut ret = lightning::shapes::tagged();",
			"pub fn shapes_tagged() -> u8 {\n\tlet mut ret = lightning::shapes::TAGGED;",
			"pub fn limit() -> u64 {\n\tlet mut ret = &lightning::shapes::LIMIT;",
			"pub fn id_length() -> u64 {\n\tlet mut ret = <lightning::shapes::Id>::LENGTH;",
		] {
			assert!(sources.contains(expected), "{} is missing in:\n{}", expected, sources);
		}
		for unexpected in ["fn hidden", "fn internal", "fn id_private", "fn name()"] {
			assert!(!sources.contains(unexpected), "{}", unexpected);
		}

		// A constant of a type which no function can return is an error, unless it is marked
		let unmappable = "pub const RANGE: core::ops::Range<u32> = 0..4;";
		let (_, errors) = generated(&src(&format!("/// This is not exported to bindings users as ranges are not mapped.\n{}", unmappable)), "consts-marked");
		assert_eq!(errors, Vec::<String>::new());
		let (_, errors) = generated(&src(unmappable), "consts-unmappable");
		assert_eq!(errors.len(), 1, "{:?}", errors);
		assert!(errors[0].starts_with("`RANGE` (in `lightning::shapes`): its type `core::ops::Range<u32>` has no mapping"), "{:?}", errors);
	}

	fn shape(method_docs: &str) -> String {
		format!(r#"
pub mod lightning {{
	pub mod shapes {{
		pub struct Holder {{ items: Vec<u32> }}
		impl Holder {{
			pub fn new() -> Self {{ Self {{ items: Vec::new() }} }}
			pub fn len(&self) -> u32 {{ self.items.len() as u32 }}
			{method_docs}
			pub fn iter(&self) -> core::slice::Iter<'_, u32> {{ self.items.iter() }}
			pub async fn wait(&self) -> u32 {{ 0 }}
		}}
		impl AsRef<Holder> for Holder {{ fn as_ref(&self) -> &Holder {{ self }} }}
	}}
}}"#, method_docs = method_docs)
	}

	#[test]
	fn unmappable_items_fail_unless_marked() {
		// (The registry of what could not be mapped is per thread: the passing case runs first)
		let marker = "/// This is not exported to bindings users as iterators are not supported.";
		assert_eq!(unmapped(&shape(marker), "marked"), Vec::<String>::new());
		// A method whose return type has no mapping is an error, naming it and the reason; the
		// `async` method and the reflexive `AsRef` impl next to it are left out by rule
		let errors = unmapped(&shape(""), "unmarked");
		assert_eq!(errors.len(), 1, "{:?}", errors);
		assert!(errors[0].starts_with("`Holder::iter` (in `lightning::shapes`): return type `core::slice::Iter<'_, u32>`"), "{:?}", errors);
	}
}
