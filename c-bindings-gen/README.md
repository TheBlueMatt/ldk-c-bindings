LDK Bindings Generator
======================

This program parses a Rust crate's AST from a single lib.rs passed in on stdin and generates the
sources of a second crate which wraps it in [uniffi](https://mozilla.github.io/uniffi-rs/)-exported
objects, enums, records and traits, from which uniffi generates bindings for Kotlin, Swift, Python
and other languages. It takes the directory to write the sources to as its only argument, and
additionally writes an `UNMAPPED.md` next to that directory, listing every public item it did not
map and why.

It is usually invoked via the `genbindings.sh` script in the top-level directory, which converts
the rust-lightning crates into a single file with calls to
`RUSTC_BOOTSTRAP=1 cargo rustc --profile=check -- --cfg=c_bindings -Zunpretty=expanded`, has this
program write `lightning-uniffi/src`, and builds the resulting `lightning-uniffi` crate.
`genbindings.sh` requires only `cargo` and a rust-lightning checkout which carries the bindings
patches.

The program used to generate LDK's C bindings (hence its name, and that of the `c_bindings` cfg
flag behind which rust-lightning keeps its bindings-friendly API variants). On this branch it only
generates the uniffi bindings:

 * `src/main.rs` loads the AST and builds the crate-wide tables (traits, aliases, trait impls,
   clonable types) the mapping is decided with,
 * `src/types.rs` holds the AST loading, path resolution and export-status logic behind those,
 * `src/blocks.rs` holds mapping-independent printing helpers, and
 * `src/uniffi_gen.rs` decides how each item is mapped and writes the crate.

See `lightning-uniffi/README.md` for what is mapped and how.
