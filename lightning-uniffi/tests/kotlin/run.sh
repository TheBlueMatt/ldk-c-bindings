#!/bin/bash
# Generates the Kotlin bindings from a built `libldk_uniffi`, compiles them and the test suite in
# this directory, and runs it. Exits non-zero if generation, compilation or any test fails.
#
# Required environment:
#   JAVA_HOME        a JDK (21+)
#   KOTLIN_HOME      an unpacked Kotlin command-line compiler (the directory containing bin/kotlinc)
#   JNA_JAR          net.java.dev.jna:jna jar
#   LDK_UNIFFI_LIB   the built cdylib (libldk_uniffi.so / .dylib), of the same sources as ../../src
#   UNIFFI_BINDGEN   a uniffi-bindgen CLI of the same uniffi version the library was built with
# Optional:
#   BUILD_DIR        where everything is generated/compiled (default: ./build; about 40MB - somewhere
#                    on disk rather than on a RAM-backed /tmp)
#   KOTLINC_HEAP     max heap for compiling the generated bindings (default: 2g)
#   TEST_JVM_OPTS    extra JVM options for the test run
# Arguments are passed to the test runner (see README.md): test-name filters, --list, --verbose...
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "$HERE/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$HERE/build}"

for var in JAVA_HOME KOTLIN_HOME JNA_JAR LDK_UNIFFI_LIB UNIFFI_BINDGEN; do
	if [ -z "${!var:-}" ]; then echo "run.sh: $var must be set (see README.md)" >&2; exit 2; fi
done
JAVA="$JAVA_HOME/bin/java"
KOTLINC="$KOTLIN_HOME/bin/kotlinc"
STDLIB="$KOTLIN_HOME/lib/kotlin-stdlib.jar"
for f in "$JAVA" "$KOTLINC" "$STDLIB" "$JNA_JAR" "$LDK_UNIFFI_LIB" "$UNIFFI_BINDGEN"; do
	if [ ! -e "$f" ]; then echo "run.sh: $f does not exist" >&2; exit 2; fi
done
export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"

mkdir -p "$BUILD_DIR/lib" "$BUILD_DIR/gen" "$BUILD_DIR/fixed"
stage() { echo; echo "=== $* ==="; }
now() { date +%s; }

# The generated code loads the library by the name uniffi derives from the crate's [lib] name, so
# expose the given file under that name whatever it is called on disk.
LIB_EXT="${LDK_UNIFFI_LIB##*.}"
ln -sf "$(cd "$(dirname "$LDK_UNIFFI_LIB")" && pwd)/$(basename "$LDK_UNIFFI_LIB")" "$BUILD_DIR/lib/libldk_uniffi.$LIB_EXT"

# Everything derived from the library is rebuilt only when the library (or the tooling) changes.
LIB_STAMP="$(sha256sum "$LDK_UNIFFI_LIB" "$UNIFFI_BINDGEN" "$HERE/tools/FixupBindings.kt" | sha256sum | cut -d' ' -f1)"
if [ "$(cat "$BUILD_DIR/bindings.stamp" 2>/dev/null || true)" != "$LIB_STAMP" ] || [ ! -f "$BUILD_DIR/ldk-bindings.jar" ]; then
	stage "Generating Kotlin bindings"
	rm -rf "$BUILD_DIR/gen" "$BUILD_DIR/fixed" "$BUILD_DIR/ldk-bindings.jar" "$BUILD_DIR/bindings.stamp"
	mkdir -p "$BUILD_DIR/gen" "$BUILD_DIR/fixed"
	# uniffi-bindgen reads the crate's metadata from the current directory.
	(cd "$CRATE_DIR" && "$UNIFFI_BINDGEN" generate --library "$BUILD_DIR/lib/libldk_uniffi.$LIB_EXT" \
		--language kotlin --no-format --out-dir "$BUILD_DIR/gen")
	GEN_KT="$(find "$BUILD_DIR/gen" -name '*.kt' | head -n1)"
	echo "generated $GEN_KT: $(wc -l < "$GEN_KT") lines, $(wc -c < "$GEN_KT") bytes"

	stage "Checking, fixing up and hardening the generated Kotlin (see tools/FixupBindings.kt)"
	"$KOTLINC" -nowarn "$HERE/tools/FixupBindings.kt" -d "$BUILD_DIR/fixup.jar"
	FIXED_KT="$BUILD_DIR/fixed/${GEN_KT#"$BUILD_DIR/gen/"}"
	mkdir -p "$(dirname "$FIXED_KT")"
	"$JAVA" -cp "$BUILD_DIR/fixup.jar:$STDLIB" FixupBindingsKt "$GEN_KT" "$FIXED_KT"

	stage "Compiling the bindings (once; this is the slow part)"
	T0=$(now)
	JAVA_OPTS="-Xmx${KOTLINC_HEAP:-2g} -Xss256m" "$KOTLINC" -nowarn -jvm-target 21 -cp "$JNA_JAR" \
		"$FIXED_KT" -d "$BUILD_DIR/ldk-bindings.jar"
	echo "bindings compiled in $(( $(now) - T0 ))s: $(wc -c < "$BUILD_DIR/ldk-bindings.jar") bytes"
	echo "$LIB_STAMP" > "$BUILD_DIR/bindings.stamp"
else
	stage "Bindings jar is up to date (library unchanged)"
fi

stage "Compiling the tests"
T0=$(now)
rm -f "$BUILD_DIR/ldk-tests.jar"
"$KOTLINC" -nowarn -jvm-target 21 -cp "$BUILD_DIR/ldk-bindings.jar:$JNA_JAR" \
	$(find "$HERE/src" -name '*.kt' | sort) -d "$BUILD_DIR/ldk-tests.jar"
echo "tests compiled in $(( $(now) - T0 ))s"

stage "Running the tests"
T0=$(now)
set +e
"$JAVA" -Xmx1g --enable-native-access=ALL-UNNAMED -XX:ErrorFile="$BUILD_DIR/hs_err_pid%p.log" \
	-Djna.library.path="$BUILD_DIR/lib" ${TEST_JVM_OPTS:-} \
	-cp "$BUILD_DIR/ldk-tests.jar:$BUILD_DIR/ldk-bindings.jar:$JNA_JAR:$STDLIB" ldktest.MainKt "$@"
RC=$?
set -e
echo "test run took $(( $(now) - T0 ))s, exit code $RC"
exit $RC
