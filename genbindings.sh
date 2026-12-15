#!/usr/bin/env bash

# Generates the uniffi bindings crate in lightning-uniffi/ from a rust-lightning checkout and
# builds it:
#  * expands each mapped rust-lightning crate (with `--cfg=c_bindings`) into a single file,
#    /tmp/crate-source.txt,
#  * runs c-bindings-gen over it, which writes lightning-uniffi/src/ (or fails, writing nothing,
#    if a public item which is not marked as not exported to bindings cannot be mapped),
#  * stamps lightning-uniffi/src/version.rs,
#  * points lightning-uniffi/Cargo.toml's rust-lightning dependencies at the checkout, and
#  * builds the lightning-uniffi crate.

set -e
set -E
set -o pipefail

function die() {
	echo "genbindings.sh: ERROR: $*" >&2
	exit 1
}
# Anything failing without a more specific message still says where we stopped.
trap 'echo "genbindings.sh: ERROR: command failed (line $LINENO): $BASH_COMMAND" >&2' ERR

# (uniffi requires std, so the `allow-std` argument which used to select a no-std build of the
# C bindings is only accepted as `true`, for existing callers)
if [ $# -lt 1 -o $# -gt 2 -o ! -d "$1/lightning" ] || [ "${2:-true}" != "true" ]; then
	echo "USAGE: $0 path-to-rust-lightning"
	echo "path-to-rust-lightning must be a rust-lightning checkout with the bindings patches applied"
	echo "(a second argument of 'true' is accepted and ignored; there is no no-std build, as uniffi requires std)"
	exit 1
fi

export LC_ALL=C

# On reasonable systems, we can use realpath here, but OSX is a diva with 20-year-old software.
ORIG_PWD="$(pwd)"
cd "$1"
LIGHTNING_PATH="$(pwd)"
LIGHTNING_GIT="$(git describe --tag --dirty --abbrev=16)" || die "Could not describe the git version of $LIGHTNING_PATH"
cd "$ORIG_PWD"
cd "$(dirname "$0")"
BINDINGS_PATH="$(pwd)"
# (Described before we regenerate anything, so that it reflects the tree we were run on)
BINDINGS_GIT="$(git describe --tag --dirty --abbrev=16)" || die "Could not describe the git version of $BINDINGS_PATH"

# rust-lightning (and everything depending on it) must be built with the `c_bindings` cfg flag,
# which selects its bindings-friendly API variants.
LDK_RUSTFLAGS="$RUSTFLAGS --cfg=c_bindings"

CRATE_SOURCE=/tmp/crate-source.txt

function sed_inplace() {
	if sed --version >/dev/null 2>&1; then
		sed -E -i "$@"
	else
		# OSX sed is for some reason not compatible with GNU sed
		sed -E -i '' "$@"
	fi
}

# Appends the macro-expanded source of the rust-lightning crate $1 to $CRATE_SOURCE as the
# module $2 (building it with the cargo arguments in $3), and points lightning-uniffi's
# dependency on it at the checkout.
function add_crate() {
	echo "Expanding $1..."
	if ! ( cd "$LIGHTNING_PATH/$1" && RUSTFLAGS="$LDK_RUSTFLAGS" RUSTC_BOOTSTRAP=1 cargo rustc --profile=check -Z avoid-dev-deps --no-default-features $3 -- --cfg=c_bindings -Zunpretty=expanded > "/tmp/$1-crate-source.txt" ); then
		rm -f "/tmp/$1-crate-source.txt"
		die "Failed to expand the $1 crate in $LIGHTNING_PATH (does it build with --cfg=c_bindings?)"
	fi
	echo "pub mod $2 {" >> "$CRATE_SOURCE"
	echo >> "$CRATE_SOURCE"
	cat "/tmp/$1-crate-source.txt" >> "$CRATE_SOURCE"
	echo "}" >> "$CRATE_SOURCE"
	rm "/tmp/$1-crate-source.txt"
	sed_inplace 's|#*'$1' = \{ .*|'$1' = \{ path = "'"$LIGHTNING_PATH"'/'$1'", default-features = false }|' lightning-uniffi/Cargo.toml
}

echo > "$CRATE_SOURCE"
add_crate lightning lightning --features=std,dnssec
add_crate lightning-types lightning_types
add_crate lightning-persister lightning_persister
add_crate lightning-background-processor lightning_background_processor --features=std,lightning/std
add_crate lightning-invoice lightning_invoice --features=std
add_crate lightning-rapid-gossip-sync lightning_rapid_gossip_sync --features=std,lightning/std
add_crate lightning-liquidity lightning_liquidity --features=std,time,lightning/std

# The uniffi crate's sources are entirely generated, so simply wipe them...
rm -rf lightning-uniffi/src
mkdir -p lightning-uniffi/src

# ...and have (the latest) c-bindings-gen write them afresh.
echo "Generating lightning-uniffi/src..."
if ! RUST_BACKTRACE=1 cargo run --release --manifest-path c-bindings-gen/Cargo.toml -- "$BINDINGS_PATH/lightning-uniffi/src/" < "$CRATE_SOURCE"; then
	die "c-bindings-gen failed, lightning-uniffi/src is incomplete (the expanded source it read is in $CRATE_SOURCE)"
fi

echo "$(cat <<EOF
/// The version of rust-lightning which these bindings were generated against.
#[uniffi::export]
pub fn ldk_version() -> String {
	"${LIGHTNING_GIT}".to_owned()
}
/// The version of the LDK uniffi bindings themselves.
#[uniffi::export]
pub fn ldk_uniffi_bindings_version() -> String {
	"${BINDINGS_GIT}".to_owned()
}
EOF
)" > lightning-uniffi/src/version.rs

echo "Building lightning-uniffi..."
if ! ( cd lightning-uniffi && RUSTFLAGS="$LDK_RUSTFLAGS" cargo build --features=std ); then
	die "The generated lightning-uniffi crate failed to build"
fi

echo "Generated and built lightning-uniffi against rust-lightning $LIGHTNING_GIT"
