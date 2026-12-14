#!/bin/bash
# Generates the Kotlin bindings from a built `libldk_uniffi`, compiles them and the test suite in
# this directory, and runs it. Exits non-zero if generation, compilation or any test fails, if JNA
# reported a thread it could not detach, or (after a run of the whole suite) if a JVM in which a
# native thread is still calling Kotlin does not exit when its main() returns.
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
# `--native-threads exit|threads [N]|bench [ROUNDS [ONLY]]|app-thread` runs src/NativeThreadCheck.kt instead.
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

run_java() {
	"$JAVA" -Xmx1g --enable-native-access=ALL-UNNAMED -XX:ErrorFile="$BUILD_DIR/hs_err_pid%p.log" \
		-Djna.library.path="$BUILD_DIR/lib" ${TEST_JVM_OPTS:-} \
		-cp "$BUILD_DIR/ldk-tests.jar:$BUILD_DIR/ldk-bindings.jar:$JNA_JAR:$STDLIB" "$@"
}

if [ "${1:-}" = "--native-threads" ]; then
	shift
	stage "Running the native-thread check: $*"
	run_java ldktest.NativeThreadCheckKt "$@"
	exit $?
fi

stage "Running the tests"
T0=$(now)
set +e
# stderr is shown as usual and kept: JNA reports a thread it could not detach there, and nowhere else.
{ run_java ldktest.MainKt "$@" 2>&1 1>&3 | tee "$BUILD_DIR/test-stderr.log" >&2; RC=${PIPESTATUS[0]}; } 3>&1
set -e
echo "test run took $(( $(now) - T0 ))s, exit code $RC"
DETACH_FAILURES="$(grep -c 'JNA: could not detach' "$BUILD_DIR/test-stderr.log" || true)"
if [ "$DETACH_FAILURES" != 0 ]; then
	echo "run.sh: FAIL: JNA could not detach a native thread $DETACH_FAILURES time(s) during the run (see \"Native threads\" in README.md)"
	RC=1
fi

# The one check which needs a JVM of its own, run whenever the whole suite is: a BackgroundProcessor's
# thread is still running, and calling Kotlin, when main() returns - the JVM must exit all the same.
WHOLE_SUITE=1
for arg in "$@"; do case "$arg" in --list) WHOLE_SUITE=0 ;; --*) ;; *) WHOLE_SUITE=0 ;; esac; done
if [ "$WHOLE_SUITE" = 1 ]; then
	stage "Checking that a native thread calling Kotlin does not keep the JVM from exiting"
	run_java ldktest.NativeThreadCheckKt exit > "$BUILD_DIR/exit-check.log" 2>&1 &
	CHECK_PID=$!
	TENTHS=0
	while kill -0 "$CHECK_PID" 2>/dev/null && [ "$TENTHS" -lt 300 ]; do sleep 0.1; TENTHS=$((TENTHS + 1)); done
	EXITED_AT=$(now)
	if kill -0 "$CHECK_PID" 2>/dev/null; then
		kill -9 "$CHECK_PID"; wait "$CHECK_PID" 2>/dev/null || true
		cat "$BUILD_DIR/exit-check.log"
		echo "run.sh: FAIL: the JVM was still running 30s after the check started"
		RC=1
	else
		CHECK_RC=0; wait "$CHECK_PID" || CHECK_RC=$?
		cat "$BUILD_DIR/exit-check.log"
		RETURNED_MS="$(sed -n 's/^MAIN-RETURNS //p' "$BUILD_DIR/exit-check.log")"
		if [ "$CHECK_RC" != 0 ] || [ -z "$RETURNED_MS" ]; then
			echo "run.sh: FAIL: the check exited with code $CHECK_RC"; RC=1
		elif [ $(( EXITED_AT - RETURNED_MS / 1000 )) -gt 5 ]; then
			echo "run.sh: FAIL: the JVM took $(( EXITED_AT - RETURNED_MS / 1000 ))s to exit after main() returned"; RC=1
		elif grep -q 'JNA: ' "$BUILD_DIR/exit-check.log"; then
			echo "run.sh: FAIL: JNA complained during the check"; RC=1
		else
			echo "the JVM exited by itself, within a second or two of main() returning"
		fi
	fi
fi
exit $RC
