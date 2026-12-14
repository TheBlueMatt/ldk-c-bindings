# Kotlin/JVM tests for the LDK uniffi bindings

A test suite for the Kotlin bindings uniffi generates from `lightning-uniffi`, porting the
scenarios of the old hand-written Java/TypeScript/C# bindings' tests
([ldk-garbagecollected](https://github.com/lightningdevkit/ldk-garbagecollected)): the usage
patterns users of those bindings had, and the ones which broke - object lifetimes under garbage
collection, trait implementations only native code references, reference cycles, reload/restore,
raw message handling, custom persisters/watchers/signers/routers, sockets, threads, and errors
thrown from callbacks.

It is a plain `main`-based runner (no test framework): every test prints `PASS`, `FAIL`,
`XFAIL` (a known bindings bug or gap: the test states the desired behaviour, is run, and must
fail - passing is reported as `XPASS` and fails the run, so the marker gets removed) or
`DISABLED` (kept in the suite but not run, because running it would hang or crash the JVM; the
reason is printed). At present nothing is expected to fail or disabled: all 242 tests pass.

## Running

```sh
export JAVA_HOME=/path/to/jdk                      # 21 or later
export KOTLIN_HOME=/path/to/kotlinc                # the directory containing bin/kotlinc
export JNA_JAR=/path/to/jna-5.x.jar
export LDK_UNIFFI_LIB=/path/to/libldk_uniffi.so    # built from ../../src
export UNIFFI_BINDGEN=/path/to/uniffi-bindgen      # same uniffi version as the library (0.29.5)
./run.sh                                           # everything; exits non-zero on any failure
./run.sh --list                                    # what there is, with xfail/disabled reasons
./run.sh gc/ errors/typed                          # only tests whose name contains one of these
./run.sh --verbose lifecycle/default               # progress details from inside the tests
./run.sh --ldk-logs lifecycle/default              # ... and LDK's own log output
./run.sh --trace some/test                         # full stack traces for failures
./run.sh --run-disabled some/test                  # run a DISABLED test anyway (expect a hang or a crash)
./run.sh --native-threads bench                    # the measurements of "Native threads calling Kotlin" below
```

`run.sh` generates the bindings from the library (`uniffi-bindgen generate --library ... --language
kotlin`), fixes them up and hardens them (see below), compiles them once into
`build/ldk-bindings.jar` (redone only when the library, the bindgen binary or the fix-up tool
change), compiles the tests against that jar and runs them. Everything it writes goes under
`build/` (override with `BUILD_DIR`; about 40MB, so keep it on disk where `/tmp` is RAM-backed).

Two things fail a run besides a failing test: a `JNA: could not detach thread` line anywhere in
the suite's stderr, and - checked after every run of the whole suite, by a small program of its
own (`src/NativeThreadCheck.kt`) - a JVM which does not exit when its `main` returns while a
`BackgroundProcessor`'s thread is still running and calling Kotlin. Both are explained under
"Native threads calling Kotlin".

Expected panics are part of several tests (the bindings turn an unexpected exception from a
Kotlin trait implementation into a native panic): their `thread '<unnamed>' panicked at ...`
lines on stderr are not failures.

### Toolchain this was developed and verified with

| What | Version | From | SHA-256 |
|---|---|---|---|
| JDK | Eclipse Temurin 25.0.5.1+2 (LTS), linux x64 | `https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz` | `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0` (matches the published `.sha256.txt`) |
| Kotlin compiler | 2.5.0 | `https://github.com/JetBrains/kotlin/releases/download/v2.5.0/kotlin-compiler-2.5.0.zip` | `eed3e0c994d7588d27f74e80c5623a97118006d78ed2c5bb756af97903815a27` (matches the published `.sha256`) |
| JNA | 5.19.1 | `https://repo1.maven.org/maven2/net/java/dev/jna/jna/5.19.1/jna-5.19.1.jar` | `4fb141dd8ef6b0585ffceea4bc49602fbc6312fa977e2c488794ea3e6aafecae` (Maven Central publishes only a SHA-1 for it, which matches: `ca303052cd617c1af2e2c8d344c98a706fb63143`) |

Nothing else is needed: the generated bindings use no coroutines (the mapped API has no `async`),
and `kotlin-stdlib` comes with the compiler.

## The generated Kotlin does not compile or load as generated

At this API size (6929 FFI functions, 4999 checksummed items, a 325k-line / 13.4MB `ldk.kt`)
uniffi 0.29.5's Kotlin output runs into the JVM's limit of 64KB of bytecode per method twice.
`tools/FixupBindings.kt` repairs both on the generated text; it works from the shape of the
generated code only (no type names), reports what it changed, and does nothing to output which
does not have a given problem.

1. **`uniffiCheckApiChecksums` is too large for a JVM method**: compilation dies with
   `MethodTooLargeException`. Split into chunks.
2. **The JNA interfaces are too large to load** - the only problem which shows at run time: JNA
   implements a `Library` interface through `java.lang.reflect.Proxy`, whose generated class looks
   every method up in its static initializer, which again exceeds 64KB
   (`IllegalArgumentException: Code length 77571 is outside the allowed range in <clinit>()void` on
   the first call into the library). uniffi already splits the checksum functions off into a
   second interface for this reason; here both halves are too big. Split into 5 + 12 further
   interfaces (6 + 12 while the bindings had builder types of their own beside the generic ones,
   4 + 9 before lightning-liquidity was mapped: the tool sizes them by itself).

Four naming problems which the tool used to repair as well are now avoided by the bindings
generator, by how it names what it exports (see "Names" in the bindings' `README.md`; the names
are the same in every language):

* **Enum variants named like a type their enum's fields use** (natively
  `OffersMessage::InvoiceRequest(InvoiceRequest)`, `SocketAddress::Hostname { hostname: Hostname,
  .. }`, `PaidBolt12Invoice::Bolt12Invoice(..)`, ...; 20 variants of 10 enums): inside the `sealed
  class` the variant's nested class hides the top-level type. They are exported with `Variant`
  appended: `SocketAddress.HostnameVariant(hostname, port)`.
* **Single-variant error enums mirroring a struct**, whose variant was named like the enum
  (`LightningException.LightningException`: "cycle in supertypes"). The variant is `Struct`:
  `throw LightningException.Struct(err, action)`, `throw ReplayEvent.Struct()`.
* **Objects used as errors which have named constructors** (`Bolt11ParseError`,
  `Bolt12ParseError`): uniffi's object template emits either the constructors' `companion object`
  or the error handler's, not both. Their constructors are functions: `bolt11ParseErrorBadPrefix()`.
* **Methods named `wait()`/`notify()`** (`Future::wait`, `Sleeper::wait`, `Notifier::notify`,
  `UtxoCompletionNotifier::notify`), which clash with the final methods of `java.lang.Object`.
  They are exported as `waitNative()`/`notifyNative()`.

The tool still *checks* the generated code for all four (and for their relatives: variants named
like their enum or like what uniffi declares inside an enum's class, methods named `finalize()` -
which kotlinc accepts and the garbage collector then calls - `toString()`, `hashCode()`,
`destroy()`, `close()`), prints what it found and fails the run if there is anything: a
regenerated library which has such a name again is a bug in the generator's naming rules, not
something to patch up here.

### Hardening uniffi's Kotlin glue

The same tool closes three holes in uniffi 0.29.5's Kotlin glue, through which ordinary Kotlin
code otherwise reaches undefined behaviour in native code. They are uniffi's to fix; until it
does, an application needs the same three rewrites (or this tool) in its own build.

1. **A destroyed object passed as an argument was a use-after-free.** A method called on a
   destroyed object (after `destroy()`/`close()`, or after a `use { }` block) throws
   `IllegalStateException`, because every method goes through the object's `callWithPointer`,
   which checks and holds its call counter. Passing the object *as an argument* went through
   `FfiConverterTypeX.lower()` instead, which cloned the stored pointer without looking: native
   code incremented the reference count of freed memory (observed: the call never returned).
   `lower()` is rewritten from `return value.uniffiClonePointer()` to
   `return value.callWithPointer { it }`: the same check, the same exception, and - as for a method
   call - a `destroy()` racing with it on another thread is deferred until the pointer has been
   cloned. Lists, optional values, enum fields and records lower their objects through the same
   function, so they are covered too (`gc/destroyed-object-passed-as-an-argument-is-refused`).
2. **An object could be collected while it was being passed.** Nothing kept a wrapper reachable
   between reading its native pointer and native code cloning it. The JVM may treat an object as
   unreachable as soon as no later use of it exists (JLS 12.6.1), which for `f(Temp())` or the last
   use of a local is *during* the call that lowers it - and uniffi's `Cleaner` then frees the
   native object on another thread. `lower()` and every `callWithPointer` now end with
   `java.lang.ref.Reference.reachabilityFence(...)` of the wrapper in a `finally`, which is what
   that function exists for: the wrapper stays reachable until the cloned (+1) pointer exists, and
   from then on the clone keeps the native object alive by itself. In the old `lower()` the window
   was real (the object was not touched again after its pointer field was read); in
   `callWithPointer` the call counter, read again after the call, kept the object alive unless
   the JIT hoists that field load, and the fence turns that into a guarantee. The window was never
   hit in this suite (`gc/temporaries-as-arguments-under-gc-from-many-threads` and
   `gc/chained-calls-on-temporaries-under-gc` hammer it), so this one is closed by argument, not
   by a test which failed before.
3. **A `java.lang.Error` thrown by a Kotlin trait implementation escaped the callback glue**, which
   caught `kotlin.Exception` only: `TODO()` (`NotImplementedError`), a failed `assert`, a stack
   overflow or an out-of-memory error propagated into JNA, which only hands it to its callback
   exception handler, and native code carried on with a return value nobody had written - silent
   success for a method returning nothing, a fee rate of 0, a null handle and a SIGSEGV for one
   returning an object. The glue now
   catches `kotlin.Throwable`, so these become what the bindings document for any unexpected
   exception: a native panic which unwinds to the outermost call and surfaces there as
   `InternalException`. Describing the error (`e.toString()` into a native buffer) is guarded as
   well, so that a second failure there (a stack that is still exhausted) cannot escape either
   (`errors/error-thrown-by-*`, `errors/stack-overflow-in-a-callback-is-reported`).

Each rewrite matches one fixed shape of generated text and is cross-checked by counting: every
class with a native pointer must have had its `lower()` rewritten or be a callback interface
(which lowers through the handle map), every `callWithPointer` must have been fenced, exactly two
glue functions must have been widened, and none of the old shapes may be left. If any of that
does not hold the tool fails with a message saying which shape is missing - a uniffi upgrade
cannot silently drop the protection.

### Native threads calling Kotlin

LDK starts threads of its own (the `BackgroundProcessor`'s) and calls Kotlin trait
implementations on them. The JVM has to be told about a thread before Java code can run on it,
which JNA does when a callback arrives on a thread the JVM does not know. What it does then, in
JNA 5.19.1 (`native/callback.c`: `dispatch_callback`, `dispose_thread_data`; `native/dispatch.c`:
`initializeThread`; `Native.java`: `detach`; `CallbackReference.java`: `getFunctionPointer`), each
point confirmed by the programs named below:

* Left to itself it attaches the thread - not as a daemon - and detaches it again when the
  callback returns: a Java thread is created and destroyed around every callback.
* Whether to detach is remembered per *thread*, not per callback. A callback made from inside
  another one on such a thread therefore tries to detach as well, the JVM refuses while Java
  frames are on the stack, and JNA prints `JNA: could not detach thread` to stderr. A build of the
  bindings which reports every such nesting counted 318 in a run of this suite, and JNA printed
  318 lines: 297 were a Kotlin `Persist` answering `getAndClearCompletedUpdates` with its generated
  default (`persistGetAndClearCompletedUpdatesDefault(this)`: native code wraps `this` in a
  temporary trait object for that call, and releasing it is a callback inside the one being
  answered), 21 a `SocketDescriptor.eq` asking the other descriptor for its `hash()`.
* The usual advice, to call `Native.detach(false)` from inside the callback, clears that flag: the
  thread stays attached until it exits, when a thread-local destructor of JNA's detaches it. But
  it stays attached as it was attached - *not* a daemon - and so keeps the JVM alive for as long
  as the native thread runs. Every implementation which may be the first to run on a thread has
  to make the call, and each call is a lookup in a synchronized map.
* `Native.setCallbackThreadInitializer(callback, CallbackThreadInitializer(daemon, detach))` says
  per callback object how a thread is to be attached when that callback is what attaches it. JNA
  consults it then and only then - and only if it was set before the callback was first turned
  into a function pointer.

The fix-up step uses the last. At the top of every callback interface's `register()`, before its
vtable is first handed to native code, it gives each callback in the vtable the same initializer:

```kotlin
internal object UniffiNativeThreadInitializer : com.sun.jna.CallbackThreadInitializer(true, false)   // daemon, no detach
internal fun uniffiKeepNativeThreadsAttached(vararg callbacks: com.sun.jna.Callback) {
    for (callback in callbacks) com.sun.jna.Native.setCallbackThreadInitializer(callback, UniffiNativeThreadInitializer)
}
// ... in uniffiCallbackInterfaceLogger:
    internal fun register(lib: UniffiLib) {
        uniffiKeepNativeThreadsAttached(`log`, uniffiFree)
        lib.uniffi_ldk_uniffi_fn_init_callback_vtable_logger(vtable)
    }
```

So a native thread is attached once, by its first callback, as a daemon, and stays attached until
it exits; nothing is added to the callbacks themselves (no call, no lock, no lookup: JNA looks
the initializer up when it attaches a thread); and applications, like this suite's harness, do
nothing at all. The tool checks that every object implementing a JNA callback is in a vtable
which is registered this way, and that `register()` is the only place a vtable reaches native code.

What that changes, measured with `src/NativeThreadCheck.kt` (`./run.sh --native-threads ...`)
against three builds: the glue as uniffi generates it (a bindings jar made with the tool's
`keepNativeThreadsAttached(lines)` call taken out), the same with every Kotlin implementation
calling `Native.detach(false)` (`TEST_JVM_OPTS=-Dldktest.detachFalse=1`), and the fix-up's:

| | as generated | `Native.detach(false)` | fix-up |
|---|---|---|---|
| JVM exits when `main` returns while a `BackgroundProcessor` runs (`exit`) | yes (the program takes 0.8 s) | **no** (killed after 30 s): its thread is attached and not a daemon | yes (the program takes 0.9 s; 25 runs of 25) |
| `JNA: could not detach thread` lines in a run of the suite | 318 | 0 | 0 |
| Java threads started for 200 processors making 600 `KVStore` writes and as many log calls (`threads 200`) | 1800 | 200 | 400 |
| threads in JNA's `Native.detach` bookkeeping after 20000 processors, before / after a collection | 0 / 0 | 19930 / 242 | 0 / 0 |
| native memory in use (glibc `mallinfo2`) after 20000 processors, 41-44 MB before | 14 MB | 14 MB | 13 MB |
| `BackgroundProcessor` start + stop | 0.75-0.90 ms | 0.58-0.71 ms | 0.61-0.73 ms |
| `EventHandler` callbacks per second, made in a row by the background thread | 1,400-2,600 | 20,100-23,100 | 16,000-23,100 |
| the same made by `processPendingEvents` on a JVM thread | 21,600-23,800 | 20,700-22,100 | 21,200-22,200 |
| `FeeEstimator` call and callback per second, from inside a callback on the background thread | 40,200-42,900 | 41,700-44,600 | 40,300-43,000 |
| the same on a JVM thread | 42,500-45,400 | 45,400-48,300 | 41,300-47,600 |

(Callback rates are medians of 5 to 11 rounds - a second of calls, or 10000 queued events - and
the ranges those of three to seven runs of the program per build, on a 32-core machine which was
running other jobs at a load of 2 to 7; single rounds vary by a third. `bench` prints them.)
Callbacks which native code makes from its own thread are an order of magnitude faster once the
thread stays attached - attaching and detaching costs 0.4 to 0.7 ms per callback - and as fast as
on a JVM thread. Everything else is the same within the noise, including against
`Native.detach(false)`: its map lookup does not show at 20 to 50 microseconds per callback, and
neither does JNA's failed detach after each nested callback. The fix-up's way starts two Java
threads per native thread (JNA attaches the thread once to ask the initializer, then for good),
which does not show in the time to start and stop a `BackgroundProcessor` either.

Threads the JVM knows already are not touched: for its own threads, and for threads an
application attached itself, JNA never consults the initializer
(`native-threads/nested-callbacks-and-errors-on-jvm-and-native-threads`,
`native-threads/application-owned-native-thread-keeps-its-own-attach-policy`). That has one
consequence worth knowing. A native thread which JNA attached for a callback *of the
application's own* (some other library calling back into Kotlin), with JNA's default of detaching
when that callback returns, and from which LDK is then used, still gets one `could not detach
thread` line per LDK callback made on it (`./run.sh --native-threads app-thread`: 5 callbacks, 5
lines, with the glue as generated and with the fix-up's alike). Nothing in LDK's glue can prevent
that short of changing how the application's thread is attached - which is what
`Native.detach(false)` inside the LDK callback does, silencing the line by leaving the
application's thread attached for good. It is for the application to say how the threads of its
callback are attached, in the same way as here: with a `CallbackThreadInitializer` of its own.

### What the tool reports

For the current library:

```
check: 0 enum variant(s) hiding a type their enum uses, 0 named like their enum (111 sealed classes checked)
check: 0 error object(s) with named constructors (6 error objects checked)
check: 0 method(s) named like one every JVM or uniffi object already has
fixup: split the API checksum checks and their JNA interface into 5 part(s)
fixup: UniffiLib: moved 6825 FFI functions into 12 further JNA interfaces (104 stay)
harden: 410 object lower() functions now refuse destroyed objects and fence their argument (48 callback-interface lowers need neither)
harden: 458 callWithPointer functions fence their receiver
harden: 2 callback glue functions catch every Throwable (2 error descriptions guarded)
threads: 263 callbacks of 48 callback interfaces attach native threads once, as daemons, and leave them attached
```

### Build figures

Compiling the fixed-up file with kotlinc 2.5.0 takes about 23 s of wall time on a 32-core machine
with the default heap limit of 2g (`KOTLINC_HEAP`; the compilation is not memory-hungry - an
earlier, somewhat smaller version of the file compiled with 768m). The result is a 10.8MB jar
(10.3MB without the hardening: `callWithPointer` is inlined into every `lower()`).
Compiling the tests against it takes about 7 s, and the whole suite runs in a little over two
minutes (two thirds of it the GC-hammered matrix): a complete `./run.sh` from an empty build
directory takes a little over two and a half minutes.

## Layout

```
run.sh                      generate, fix up, compile, run
tools/FixupBindings.kt      the two repairs, three hardenings and the thread attachment above, and the
                            checks for the naming problems
src/Main.kt                 registers the test groups
src/NativeThreadCheck.kt    a program of its own: the JVM-exit check run.sh makes, and the
                            measurements of "Native threads calling Kotlin"
src/harness/Harness.kt      test registry and runner, checks, GC helpers
src/harness/Bitcoin.kt      hand-rolled transactions, block headers, a fake chain
src/harness/Node.kt         TestNode: a complete node from the bindings, every component
                            selectable between LDK's and a Kotlin implementation (NodeConfig)
src/harness/ForeignImpls.kt the Kotlin trait implementations a node may use
src/harness/Net.kt          in-memory peer connections through Kotlin SocketDescriptors
src/harness/TcpNet.kt       peer connections over localhost TCP (the old NioPeerHandler, raw API)
src/tests/Lifecycle.kt      HumanObjectPeerTest: the full lifecycle and its configuration matrix
src/tests/MessageTests.kt   PeerTest, ManualMsgHandlingPeerTest, the TypeScript and C# node tests
src/tests/GcTests.kt        lifetimes, cycles, use after destroy
src/tests/ErrorTests.kt     typed errors; exceptions thrown from Kotlin trait implementations
src/tests/ValueTests.kt     value conversions, serialization, stand-alone BOLT 11/12 tests
src/tests/BackgroundTests.kt  BackgroundProcessor, restart from persisted state (ChannelManagerConstructor)
src/tests/NetTests.kt       real sockets; many threads on the same objects
src/tests/NewApiTests.kt    view objects, provided trait methods and their defaults, consumed objects,
                            Kotlin scorers, lightning-liquidity
src/tests/HandleTests.kt    trait handles of native objects and of Kotlin implementations, the live
                            monitor view, clone()
src/tests/NativeThreadTests.kt  threads started by native code: attached once, as daemons, gone when they
                            exit; callbacks inside callbacks on them; threads which are not LDK's
src/tests/BuilderTests.kt   the BOLT 12 builders, from a constructor, a ChannelManager and an
                            OffersMessageFlow alike: chained setters, finishing twice, clones, what
                            stays borrowed
src/tests/SetterTests.kt    the other builder-style setters (RecipientOnionFields, payer proof and
                            splice funding builders): statements, chains, failures, what a call leaves
src/tests/WeakReferenceTests.kt  implementations which hold LDK objects through a WeakReference: no
                            cycle, and what the reference does not tell
```

## What is ported from where

`HumanObjectPeerTest` ran one flow under 10 boolean flags. Each flag (or its equivalent here) is a
test of its own under `lifecycle/`, and `lifecycle/matrix/` runs 108 combinations with a thread
forcing garbage collections throughout, as the original did.

| Old test / flag | Here |
|---|---|
| `HumanObjectPeerTest` flow (connect, open, confirm, invoice, pay, claim, close, custom message, leak check) | `lifecycle/default` and everything else under `lifecycle/` |
| `nice_close` | `lifecycle/force-close` (+ sweep via `OutputSpender`), every `*-force-close`, half the matrix |
| `use_km_wrapper` | `lifecycle/kotlin-key-wrappers` (Kotlin `EntropySource`/`NodeSigner`/`SignerProvider`) |
| `use_full_km_wrapper` | `lifecycle/kotlin-channel-signer*` (Kotlin `EcdsaChannelSigner`) |
| `use_manual_watch` | `lifecycle/kotlin-watch*` (Kotlin `chain::Watch` holding the monitors) |
| (Kotlin `Persist` in every `ChainMonitor` run; async completion is new) | `lifecycle/async-persist*` (completion by `channelMonitorUpdated`, or by the Kotlin `Persist`'s own `getAndClearCompletedUpdates`) |
| `reload_peers`, `break_cross_peer_refs` | `lifecycle/reload`, `lifecycle/reload-sharing-monitor-objects`, `lifecycle/reload-*` |
| `use_filter` | `lifecycle/kotlin-filter`, `gc/option-of-trait-argument-stays-alive` |
| `use_ignore_handler` | `lifecycle/ignoring-routing-handler` |
| `use_chan_manager_constructor` | `background/*` (BackgroundProcessor with Kotlin KVStore/EventHandler, restart, duplicate monitors) |
| `use_invoice_payer` | `lifecycle/pay-via-invoice-api` |
| `nio_peer_handler` | `tcp/lifecycle*` and the rest of `tcp/` |
| Kotlin `Router` calling `find_route` with a Java `ScoreLookUp` | `lifecycle/kotlin-router-calling-find-route-with-a-kotlin-scorer*` (a Kotlin `Score` behind a `MultiThreadedLockableScore`, the penalty a byte of the candidate's source node as in the old test); `lifecycle/kotlin-scorer-in-the-default-router`; `lifecycle/kotlin-router` (a Kotlin router delegating to `DefaultRouter`); `scorer/*` |
| Kotlin `MessageRouter` | `lifecycle/kotlin-message-router` |
| Kotlin `CustomMessageHandler` | every lifecycle run; `lifecycle/ignoring-custom-message-handler` for the default |
| GC thread, `must_free_objs` | `lifecycle/matrix/*`, the leak check at the end of every lifecycle run, `gc/*` |
| `PeerTest` (raw handles, route + `send_payment`) | `messages/payment-over-explicit-route` |
| `ManualMsgHandlingPeerTest` | `messages/kotlin-channel-and-routing-message-handlers` |
| `tests.mts`: Ping / OutPoint round trips | `values/serialization-round-trips` |
| `tests.mts`: `create_channel` error, hand-carried messages | `messages/channel-and-bolt12-payment-by-hand-carried-messages` |
| `tests.mts`: PeerManager with synchronous sockets, persistence future | `messages/synchronous-sockets-and-persistence-future` |
| `tests.mts`: custom onion messages, wrapped `OnionMessageHandler` | `messages/custom-onion-messages-through-kotlin-handlers` |
| `tests.mts`: NetworkGraph locking | `messages/network-graph-read-write-interleaving` |
| `tests.mts`: `CResult_*` handle test, allocation counter | not applicable: results are return values/exceptions; there is no allocation counter (leaks are checked with weak references instead) |
| `tests.cs` `SimpleConstructionTest` | `values/serialization-round-trips` |
| `tests.cs` `SimpleTraitTest` (call a C# impl through its native wrapper) | `handles/handles-of-kotlin-implementations` (a Kotlin `FeeEstimator` called through its `AnyFeeEstimator` handle) |
| `tests.cs` `NodeTest` | `messages/channel-and-bolt12-payment-by-hand-carried-messages` (carried further: the payment completes) |
| `tests.cs` `Bolt12ParseTest` | `values/bolt12-offer-parsing` |
| `tests.cs` `Bolt12RespondTest` | `values/bolt12-invoice-built-step-by-step-from-builders-under-gc` (offer, request and invoice builders, each outliving what it was made from; derived signing keys) and `values/bolt12-recipient-side-by-hand-with-a-kotlin-signing-function` (explicit keys, the invoice signed by a Kotlin `SignBolt12InvoiceFn`) |
| `tests.cs` `SimpleAddressTest` | not expressible as such: `Address` is a string and no API takes one; addresses coming out are checked in the BOLT 12 test |
| `node-net/test/test.mts` | `tcp/bare-peer-managers-connect-and-disconnect` (address parsing: `values/enums`) |

New with the API as of `fe04d5d`: `views/*` (view objects kept past their parents, mutated parents, `free()`), `defaults/*`
(provided trait methods in Kotlin and the `...Default` functions), `consumed/*`, `scorer/*`,
`liquidity/*` (an LSPS0 + LSPS2 round trip through `LiquidityManagerSync`, also inside the BackgroundProcessor).

New with the API as of `86e948e`: `handles/*` (handles of native objects and of Kotlin implementations held
only by one side, many handles of one object, destroyed handles, an implementation holding its own handle, and a
stack-sampling check that native objects in slots are no longer called through Kotlin), the BOLT 12 builder
tests under `values/`, `monitor/*` (the live `LockedChannelMonitor` view across updates and after the monitor is
archived), `clone/*`.

With the fix-up step attaching native threads: `native-threads/*` (a BackgroundProcessor's thread is one Java
daemon thread from its first callback until it exits; 200 processors leave no thread and no JNA bookkeeping
behind; callbacks inside callbacks, an `Error` three callbacks deep and destroyed objects on JVM threads and on
a native thread alike; a native thread of the application's own keeps the attach policy the application gave it).

With one kind of BOLT 12 builder, whoever makes it (`71982d9`): `builders/*`, each test over builders from a
stand-alone constructor, a `ChannelManager` and an `OffersMessageFlow` - setters as statements and chained
(`setters-*`, `chained-setters-under-gc-*`), a failed setter (`a-failed-setter-*`), build, change, build again
with every result verified by the other side (`finishers-*`), `clones-*`, what stays borrowed
(`finished-builders-*`, `flow-refuses-changes-*`), `free()` and `destroy()` (`freed-and-destroyed-*`), the
builders which borrow nothing (`builders-with-explicit-metadata-*`), the flow's `static-invoice-builder-*`,
and `an-unsigned-invoice-*` (signed more than once).

With every builder-style setter returning its object (`5a0aea5`): `setters/*` - `RecipientOnionFields.withCustomTlvs`
(also chained in the argument of a payment whose recipient then sees the TLVs), the two payer proof builders
(over an invoice paid by hand) and the splice funding builders (`FundingBuilder`, and `SyncFundingBuilder` with
a wallet in Kotlin, as far as they go without negotiating a splice): as statements, chained, through what a
setter returned, after a failing setter, and for what thousands of calls leave behind in native memory.

`weak/*`: see "Avoiding cycles with weak references".

Beyond the old suites, from their bug history: `values/*` (strings, unsigned maxima, u128, empty
and optional values, enums), `errors/*`, `gc/*`, `threads/*`, `tcp/partial-writes-*`,
`tcp/failed-connects-*`, `tcp/connection-survives-timer-ticks`.

## Known issues the suite pins down

Nothing is disabled or expected to fail (`./run.sh --list` prints the authoritative list, with
reasons when there are any). What used to be:

* A destroyed object passed as an argument (a use-after-free) and a `java.lang.Error` thrown from
  a Kotlin trait implementation (silent success, a zero, or a SIGSEGV) are uniffi glue bugs which
  the fix-up step now closes (see "Hardening uniffi's Kotlin glue"); the four tests are ordinary
  passing tests. The suite's own `CheckFailed` is still an `Exception`, and the runner still
  fails a test if anything escaped a callback into JNA.
* The two BOLT 12 gaps (an invoice request for an offer on another chain, the recipient side by
  hand) are closed by the real builders.

Not failures, but behaviour the tests document:

* A Kotlin object which references the native object holding it is never collected, until the
  cycle is broken or one end is destroyed (`gc/cycle-*`, `gc/connected-socket-descriptors-*`,
  `scorer/kotlin-score-holding-its-own-handle-is-a-cycle`, `liquidity/liquidity-manager-referenced-*`).
  Wrapping implementations in handles changes none of these, and adds the shortest cycle yet: an
  implementation which keeps its own handle (`class Sock : SocketDescriptor { val handle =
  AnySocketDescriptor(this) }`) is never collected, with no other object involved
  (`handles/kotlin-implementation-holding-its-own-handle-is-a-cycle`). The harness's sockets make
  a fresh handle per call instead; handles of one socket are equal to native code through the
  socket's `eq`/`hash`.
* `destroy()` while a call is in flight is deferred and the object stays usable meanwhile
  (`gc/destroy-during-a-call-on-another-thread`).
* `chainMonitor.getMonitor(id)` is a live view: it shows the monitor as it is at each call, any
  number of them block nothing, and once the monitor is archived every call on them throws
  `InternalException` ("... is gone"). `view.asChannelMonitor()` and the monitors a `Persist`
  implementation is given are snapshots (`monitor/*`, `gc/objects-received-in-callbacks-*`).
* The BOLT 12 builders behave alike whoever made them - a constructor, a `ChannelManager`, an
  `OffersMessageFlow` (`builders/*`, each test over all three; the BOLT 12 tests under `values/`):
  * A setter changes the builder and returns it, so `builder.amountMsats(1000uL)` works as a
    statement and in a chain. What it returns is *another Kotlin object for the same builder*,
    not the receiver: a change through either shows through both.
  * A fallible setter which fails throws and leaves the builder as it was; in a chain, what came
    before it has happened.
  * A finisher (`build()`, `buildAndSign()`) runs on a copy: the builder can be finished again,
    or changed and finished again, and every result is derived from what the builder holds at
    that moment - two offers, refunds or invoice requests built around a change are both accepted
    by the other side. An unsigned invoice can likewise be signed more than once.
  * `clone()` gives an independent builder.
  * A builder keeps what it borrows alive - its `ChannelManager`, or a whole `OffersMessageFlow`
    whose Kotlin object is gone - however often it was finished, until it is `free()`d or
    collected; a clone borrows for itself. A flow refuses to be changed for as long
    (`InternalException`, "cannot be changed while ...").
  * **`free()` is what gives the borrow back, not `destroy()`, `close()` or `use { }`.** Those end
    one Kotlin object, and every setter call has made another one for the same builder: after
    `builder.amountMsats(1000uL)`, even written as a statement, closing `builder` leaves the
    builder - and the flow it borrows - to an object nobody has a name for, until the collector
    gets to it. `free()` ends the builder itself, through whichever of its objects it is called,
    and the others then say "was freed and can no longer be used". For the same reason a
    one-liner (`flow.createOfferBuilder(..).amountMsats(..).build()`) leaves the flow borrowed
    until the next collection: keep the builder in a variable and `free()` it where the flow is
    to be changed afterwards. (`OfferBuilderExplicitMetadata` and `RefundBuilderSignOnly`, which
    only their constructors make, borrow nothing and have no `free()`.)
* A panic inside a `ChannelManager` call poisons it (`errors/panic-inside-*`).

### Avoiding cycles with weak references

A Kotlin implementation which holds the LDK object that holds it - a `Persist` its `ChainMonitor`,
to report asynchronous writes; a message handler its `PeerManager`, to have something sent - is
never collected, and neither is anything those objects hold. The bindings have no weak objects to
offer for this, and none are needed: `java.lang.ref.WeakReference` does it, under one rule.

**Weak in the implementation, strong in the application, the same object.** The implementation
keeps a `WeakReference` to the very Kotlin object which the application holds for as long as it
uses the node:

```kotlin
class WritingPersister(...) : Persist {
    var chainMonitor: WeakReference<ChainMonitor>? = null
    fun completeWritten(channelId: ChannelId, updateId: ULong) { chainMonitor?.get()?.channelMonitorUpdated(channelId, updateId) }
    ...
}
val persister = WritingPersister(...)
val chainMonitor = ChainMonitor(filter, broadcaster, logger, feeEstimator, AnyPersist(persister), ...)   // the application keeps this
persister.chainMonitor = WeakReference(chainMonitor)
```

While the application holds its objects the reference works like any other: in
`weak/persist-holding-its-chain-monitor-weakly-*` a channel is opened and a payment made with every
monitor update answered `IN_PROGRESS` and completed through `chainMonitor.get()`. When the
application lets go of its objects, the implementation, the `ChainMonitor` and all they held are
collected, without a `destroy()` anywhere; the same persister holding the same object strongly
stays, with the monitor's logger, fee estimator and broadcaster, until the reference is cleared by
hand. `weak/custom-message-handler-holding-its-peer-manager-weakly` shows the same for a
`CustomMessageHandler` and its `PeerManager`.

**The caveat: the reference is to that one Kotlin object, not to the native object.** If the
application drops its `ChainMonitor` object and keeps only the `ChannelManager` - which holds the
native monitor as its `Watch`, so everything goes on working - the reference is empty after the
next collection although the monitor is as alive as before. For an asynchronous persister that is
silent and serious (`weak/weak-reference-is-empty-once-*`): the next payment's monitor update still
reaches `updatePersistedChannel`, the completion has nobody to go to, the update stays in progress,
and the channel is paused - the payment never leaves, a second one is not even persisted, no event
and no error says why, and nothing can complete the update any more, because nothing can produce
a `ChainMonitor` object for that monitor again. So: an object an implementation reaches weakly must
be held by the application itself, for as long as the implementation may need it - and an
implementation which finds its reference empty should say so loudly rather than skip the call.

Two neighbouring cases, both in `weak/`:

* Not everything which looks like a cycle is one. An `EventHandler` given to a
  `BackgroundProcessor` may hold the `ChannelManager` strongly (to claim payments, say): nothing the
  manager holds leads back to the handler, which belongs to the processor, and when the
  application drops the processor its thread stops and lets the handler go. The cycle there is
  the handler holding *the processor* (as part of some "node" object which has everything): its
  thread holds the handler and the handler holds it, so it is never dropped, never stops, and
  keeps the whole node. That is what the handler has to hold weakly.
* A weak reference to an implementation's *own handle* is no use as the handle to keep.
  Holding `AnySocketDescriptor(this)` strongly in the socket is a cycle; holding it weakly is not,
  but then nothing holds that Kotlin object at all - native code holds the implementation, not
  the handle object it was given through - and it is gone at the next collection while the
  `PeerManager` still uses the socket. Make a handle where one is needed (or cache it weakly and
  make a new one when the cache is empty): any handle of a socket names it, through its `eq`/`hash`.

Two things about threads and slots an application will want to know as well:

* Threads which native code starts (the BackgroundProcessor's) are attached to the JVM by their
  first callback, as daemon threads, and stay attached until they exit: the fix-up step sees to
  it (see "Native threads calling Kotlin"), and neither the harness nor an application has to
  call `com.sun.jna.Native.detach(false)` any more. Such a thread never keeps the JVM alive, so
  whatever must be on disk before the process ends has to be asked for: `stop()` the
  `BackgroundProcessor` (it persists a last time) before returning from `main`.
* A native object in a slot is called natively. Trait slots take handles (`AnyRouter`, ...), and
  the handle of a native object (`keysManager.asEntropySource()`,
  `channelManager.asChannelMessageHandler()`) is that object, not a Kotlin wrapper around it:
  calls between native components no longer travel native -> Kotlin -> native as they did when
  slots took uniffi trait objects. `handles/native-objects-in-slots-are-not-called-through-kotlin`
  checks it by sampling every thread's stack during ten payments: the only callback glue ever on
  a stack is that of the traits the node implements in Kotlin, while the same run with Kotlin key
  wrappers shows `NodeSigner`, `EntropySource` and `SignerProvider` as well. The suite as a whole
  runs in about 125 s where it took 150 s before, with more tests.

## Notes on the API as the tests use it

The suite was first written against `0df0ae2` and funnelled everything that was about to change
through one file. With the API of `fe04d5d` that indirection is gone; the tests call it directly:

* Guards are view objects: `graph.readOnly().listChannels()`, `commitmentTx.trust().txid()`,
  `commitmentTx.verify(params.asCounterpartyBroadcastable())`, `channelInfo.asDirectedTo(node)`
  (`ForeignRouter`, `WrappedChannelSigner`, `views/*`).
* Provided trait methods are required of Kotlin implementations. `ForeignImpls.kt` and the tests
  show the three ways of meeting that: own logic (`ForeignRouter.findRouteWithId`,
  `TestPersister.getAndClearCompletedUpdates` in its `viaCompletedUpdates` mode), the generated
  default function (`routerFindRouteWithIdDefault`, `persistGetAndClearCompletedUpdatesDefault`,
  `listenBlockConnectedDefault`, `dnsResolverMessageHandler...Default`), or delegation to a native
  implementation (`OneHopRouter`, `MonitorKeepingPersister`).
* Builder-style methods update the object and return it, everywhere: `onion.withCustomTlvs(tlvs)`,
  the `include...`/`withProofNote` setters of the payer proof builders, `addOutput`/`addInput`/
  `addValue`/... of the splice funding builders, like the BOLT 12 builders' setters. They work as
  statements and chained (`RecipientOnionFields.secretOnly(secret, amount).withCustomTlvs(tlvs)`
  as an argument); what they return is another Kotlin object for the same object, so a change
  through either shows through both; a fallible one which fails throws and leaves the object as
  it was, with what came before it in a chain applied (`setters/*`).
* Scorers reach routers and the BackgroundProcessor as an `AnyScore` handle
  (`TestNode`'s `Parts.scorerHandle`: `scorer.asScore()`, or `AnyScore(KotlinScore(..))`);
  `BackgroundProcessor.start` takes the node's `LiquidityManagerSync` when it has one
  (`TestNode.startBackground`).

With the API of `86e948e`:

* Every trait slot takes a handle. A Kotlin implementation is wrapped where it is handed over
  (`AnyLogger(TestLogger(..))`, `AnyPersist(TestPersister(..))`), a native object gives its own
  (`keysManager.asNodeSigner()`, `chainMonitor.asWatch()`, `scorer.asScore()`). Handles carry the
  trait's methods, so a Kotlin wrapper around a native implementation holds a handle and calls it
  (`WrappedNodeSigner(inner: AnyNodeSigner)`, `ForeignRouter(inner: AnyRouter)`). What a Kotlin
  implementation *receives* and *returns* are handles too (`deriveChannelSigner` returns
  `AnyEcdsaChannelSigner`, `CustomMessageHandler.read` returns `AnyType?`); the exceptions are the
  generated `...Default` functions and `SocketDescriptor.eq(other)`, which take the bare interface.
* Builders are objects with the native methods: rust-lightning's generic builders, one Kotlin type
  for each instantiation in use, named after the builder and its type arguments
  (`OfferBuilderDerivedMetadata`, `OfferBuilderExplicitMetadata`, `RefundBuilderAll`,
  `RefundBuilderSignOnly`, `InvoiceRequestBuilder`, `InvoiceBuilderExplicitSigningPubkey`,
  `InvoiceBuilderDerivedSigningPubkey`, `StaticInvoiceBuilder`). A `ChannelManager` and an
  `OffersMessageFlow` hand out the same types. How they behave is under "Known issues the suite
  pins down".
* `X.tryFromString`/`X.tryFromBytes` where rust-lightning has `TryFrom` (`Hostname.tryFromString`),
  `clone()` on everything which is `Clone` natively (an independent copy; assignment is an alias).

One rule for tests which restart nodes came out of a flaky test (`Scenario.reload`): take a node
off the network *before* serializing it. With real sockets (or any delivery thread) the peer's
messages keep arriving while the test thread serializes, and whatever the old node handles after
its `ChannelManager` was written advances its monitors past that manager - always, when the
restored node is given the old node's live monitor objects (a Kotlin `Watch`). LDK answers a
manager older than its monitors by closing the channel (`ClosureReason.OutdatedChannelManager`),
which is right, and not what the test meant to ask.
