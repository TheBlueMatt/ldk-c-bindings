#!/usr/bin/env bash

set -e
set -x

if [ ! -d "$1/lightning" -o "$2" != "true" -a "$2" != "false" ]; then
	echo "USAGE: $0 path-to-rust-lightning allow-std"
	echo "allow-std must be either 'true' or 'false' to indicate if we should be built relying on time and pthread support"
	exit 1
fi

export LC_ALL=C

# On reasonable systems, we can use realpath here, but OSX is a diva with 20-year-old software.
ORIG_PWD="$(pwd)"
cd "$1"
LIGHTNING_PATH="$(pwd)"
LIGHTNING_GIT="$(git describe --tag --dirty --abbrev=16)"
cd "$ORIG_PWD"

# Generate the uniffi bindings

# First we set various compiler flags...
HOST_PLATFORM="$(rustc --version --verbose | grep "host:" | awk '{ print $2 }')"
ENV_TARGET=$(echo $HOST_PLATFORM | sed 's/-/_/g')

RUSTC_MINOR_VERSION=$(rustc --version | awk '{ split($2,a,"."); print a[2] }')

# Set path to include our rustc wrapper
export LDK_RUSTC_PATH="$(which rustc)"
export RUSTC="$(pwd)/deterministic-build-wrappers/rustc"

# Set up CFLAGS and RUSTFLAGS vars appropriately for building libsecp256k1 and demo apps...
BASE_CFLAGS="" # CFLAGS for libsecp256k1

# Remap paths so that our builds are deterministic
BASE_RUSTFLAGS="--cfg=c_bindings --remap-path-prefix $LIGHTNING_PATH=rust-lightning --remap-path-prefix $(pwd)=ldk-c-bindings --remap-path-prefix $HOME/.cargo="

# If the C compiler supports it, also set -ffile-prefix-map
echo "int main() {}" > genbindings_path_map_test_file.c
clang -o /dev/null -ffile-prefix-map=$HOME/.cargo= genbindings_path_map_test_file.c > /dev/null 2>&1 &&
export BASE_CFLAGS="-ffile-prefix-map=$HOME/.cargo="

BASE_CFLAGS="$BASE_CFLAGS -frandom-seed=42"

HOST_OSX=false
if [ "$HOST_PLATFORM" = "x86_64-apple-darwin" ]; then
	HOST_OSX=true
elif [ "$HOST_PLATFORM" = "aarch64-apple-darwin" ]; then
	HOST_OSX=true
fi

BASE_HOST_CFLAGS="$BASE_CFLAGS"

if [ "$MACOS_SDK" = "" -a "$HOST_OSX" = "true" ]; then
	MACOS_SDK="$(xcrun --show-sdk-path)"
	[ "$MACOS_SDK" = "" ] && exit 1
fi

if [ "$MACOS_SDK" != "" ]; then
	export MACOSX_DEPLOYMENT_TARGET=10.9
	BASE_HOST_OSX_CFLAGS="$BASE_HOST_CFLAGS -isysroot$MACOS_SDK -mmacosx-version-min=10.9"
	export CFLAGS_aarch64_apple_darwin="$BASE_HOST_OSX_CFLAGS --target=aarch64-apple-darwin -mcpu=apple-a14"
	export CFLAGS_x86_64_apple_darwin="$BASE_HOST_OSX_CFLAGS --target=x86_64-apple-darwin -march=sandybridge -mtune=sandybridge"
	if [ "$HOST_OSX" = "true" ]; then
		BASE_HOST_CFLAGS="$BASE_HOST_OSX_CFLAGS --target=$HOST_PLATFORM"
	fi
fi

rm genbindings_path_map_test_file.c

case "$ENV_TARGET" in
	"x86_64"*)
		export RUSTFLAGS="$BASE_RUSTFLAGS -C target-cpu=sandybridge"
		export BASE_HOST_CFLAGS="$BASE_HOST_CFLAGS -march=sandybridge -mtune=sandybridge"
		export CFLAGS_$ENV_TARGET="$BASE_HOST_CFLAGS"
		;;
	"aarch64_apple_darwin")
		export RUSTFLAGS="$BASE_RUSTFLAGS -C target-cpu=apple-a14"
		export BASE_HOST_CFLAGS="$BASE_HOST_CFLAGS -mcpu=apple-a14"
		export CFLAGS_$ENV_TARGET="$BASE_HOST_CFLAGS"
		;;
	*)
		# Assume this isn't targeted at another host and build for the host's CPU.
		export RUSTFLAGS="$BASE_RUSTFLAGS -C target-cpu=native"
		export BASE_HOST_CFLAGS="$BASE_HOST_CFLAGS -march=native -mtune=native"
		export CFLAGS_$ENV_TARGET="$BASE_HOST_CFLAGS"
		;;
esac

# First build the latest c-bindings-gen binary
cd c-bindings-gen && cargo build --release && cd ..

# Before we wipe and regenerate anything, generate version define tags
BINDINGS_GIT="$(git describe --tag --dirty --abbrev=16)"

# The uniffi crate's sources are entirely generated, so simply wipe them
rm -rf lightning-uniffi/src
mkdir -p lightning-uniffi/src

# Finally, run the c-bindings-gen binary, building fresh bindings.
BIN="$(pwd)/c-bindings-gen/target/release/c-bindings-gen"

function is_gnu_sed(){
  sed --version >/dev/null 2>&1
}

function add_crate() {
	pushd "$LIGHTNING_PATH/$1"
	RUSTC_BOOTSTRAP=1 cargo rustc --profile=check -Z avoid-dev-deps --no-default-features $3 -- --cfg=c_bindings -Zunpretty=expanded > /tmp/$1-crate-source.txt
	popd
	if [ "$HOST_OSX" = "true" ]; then
		sed -i".original" "1i\\
pub mod $2 {
" /tmp/$1-crate-source.txt
	else
		sed -i "1ipub mod $2 {\n" /tmp/$1-crate-source.txt
	fi
	echo "}" >> /tmp/$1-crate-source.txt
	cat /tmp/$1-crate-source.txt >> /tmp/crate-source.txt
	rm /tmp/$1-crate-source.txt
	if is_gnu_sed; then
		sed -E -i 's|#*'$1' = \{ .*|'$1' = \{ path = "'"$LIGHTNING_PATH"'/'$1'", default-features = false }|' lightning-uniffi/Cargo.toml
	else
		# OSX sed is for some reason not compatible with GNU sed
		sed -E -i '' 's|#*'$1' = \{ .*|'$1' = \{ path = "'"$LIGHTNING_PATH"'/'$1'", default-features = false }|' lightning-uniffi/Cargo.toml
	fi
}

function drop_crate() {
	if is_gnu_sed; then
		sed -E -i 's|'$1' = \{ (.*)|#'$1' = \{ \1|' lightning-uniffi/Cargo.toml
	else
		# OSX sed is for some reason not compatible with GNU sed
		sed -E -i '' 's|'$1' = \{ (.*)|#'$1' = \{ \1|' lightning-uniffi/Cargo.toml
	fi
}

echo > /tmp/crate-source.txt
if [ "$2" = "true" ]; then
	add_crate lightning lightning --features=std,dnssec
	add_crate lightning-types lightning_types
	add_crate "lightning-persister" "lightning_persister"
	add_crate "lightning-background-processor" "lightning_background_processor" --features=std,lightning/std
	add_crate "lightning-invoice" "lightning_invoice" --features=std
	add_crate "lightning-rapid-gossip-sync" "lightning_rapid_gossip_sync" --features=std,lightning/std
	add_crate "lightning-liquidity" "lightning_liquidity" --features=std,time,lightning/std
else
	add_crate lightning lightning --features=dnssec
	add_crate lightning-types lightning_types
	drop_crate "lightning-persister"
	add_crate "lightning-background-processor" "lightning_background_processor"
	add_crate "lightning-rapid-gossip-sync" "lightning_rapid_gossip_sync"
	add_crate "lightning-invoice" "lightning_invoice"
	add_crate "lightning-liquidity" "lightning_liquidity"
fi

OUT_UNIFFI="$(pwd)/lightning-uniffi/src"

cat /tmp/crate-source.txt | RUST_BACKTRACE=1 "$BIN" "$OUT_UNIFFI/"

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

# Build the uniffi-exported bindings crate. Note that it (and uniffi itself) require
# std, so we skip building it entirely when building for no-std.
if [ "$2" = "true" ]; then
	pushd lightning-uniffi
	cargo build --features=std
	popd
fi
