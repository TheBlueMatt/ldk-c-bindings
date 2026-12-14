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
reason is printed).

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
./run.sh --run-disabled gc/destroyed-object        # run a DISABLED test anyway (expect a hang or a crash)
```

`run.sh` generates the bindings from the library (`uniffi-bindgen generate --library ... --language
kotlin`), fixes them up (see below), compiles them once into `build/ldk-bindings.jar` (redone only
when the library, the bindgen binary or the fix-up tool change), compiles the tests against that
jar and runs them. Everything it writes goes under `build/` (override with `BUILD_DIR`).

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

At this API size (5999 FFI functions, 4199 checksummed items, a 277k-line / 11.2MB `ldk.kt`)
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
   second interface for this reason; here both halves are too big. Split into 5 + 11 further
   interfaces (4 + 9 before lightning-liquidity was mapped: the tool sizes them by itself).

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

Compiling the fixed-up file with kotlinc 2.5.0 takes about 23 s of wall time on a 32-core machine
(130 s of CPU time) and is not memory-hungry: peak RSS was 1.9GB with a 4g heap limit, 1.6GB with
1g and 1.4GB with 768m, all succeeding (2.5GB when allowed 20g). `KOTLINC_HEAP` sets the limit
(default 4g). The result is an 8MB jar. Compiling the tests against it takes about 6 s, and the
whole suite runs in about two and a half minutes (two thirds of it the GC-hammered matrix).

## Layout

```
run.sh                      generate, fix up, compile, run
tools/FixupBindings.kt      the two repairs above, and the checks for the naming problems
src/Main.kt                 registers the test groups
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
src/tests/NewApiTests.kt    view objects, provided trait methods and their defaults, in-place builders,
                            consumed objects, Kotlin scorers, lightning-liquidity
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
| `tests.cs` `SimpleTraitTest` (call a C# impl through its native wrapper) | not applicable: a Kotlin implementation is an ordinary object; native code calling one is covered everywhere |
| `tests.cs` `NodeTest` | `messages/channel-and-bolt12-payment-by-hand-carried-messages` (carried further: the payment completes) |
| `tests.cs` `Bolt12ParseTest` | `values/bolt12-offer-parsing` |
| `tests.cs` `Bolt12RespondTest` | `values/bolt12-invoice-request-and-unsigned-invoice-step-by-step-under-gc`; the recipient half is `XFAIL values/bolt12-recipient-side-by-hand` |
| `tests.cs` `SimpleAddressTest` | not expressible as such: `Address` is a string and no API takes one; addresses coming out are checked in the BOLT 12 test |
| `node-net/test/test.mts` | `tcp/bare-peer-managers-connect-and-disconnect` (address parsing: `values/enums`) |

New with the API as of `fe04d5d`: `views/*` (view objects kept past their parents, mutated parents, `free()`), `defaults/*`
(provided trait methods in Kotlin and the `...Default` functions), `builders/*`, `consumed/*`, `scorer/*`,
`liquidity/*` (an LSPS0 + LSPS2 round trip through `LiquidityManagerSync`, also inside the BackgroundProcessor).

Beyond the old suites, from their bug history: `values/*` (strings, unsigned maxima, u128, empty
and optional values, enums), `errors/*`, `gc/*`, `threads/*`, `tcp/partial-writes-*`,
`tcp/failed-connects-*`, `tcp/connection-survives-timer-ticks`.

## Known issues the suite pins down

`./run.sh --list` prints the authoritative list with reasons. In short:

* `DISABLED gc/destroyed-object-passed-as-an-argument` - uniffi's Kotlin `lower()` does not check
  for destroyed objects: use-after-free in native code (observed: the call never returns).
* `DISABLED errors/error-thrown-by-an-object-returning-callback`, `XFAIL
  errors/error-thrown-by-a-{void,value-returning}-callback-is-reported` - uniffi's Kotlin callback
  glue catches `kotlin.Exception` only; a `java.lang.Error` (`TODO()`, a failed `assert`, stack
  overflow, out of memory) escapes, and native code continues with no return value (observed:
  silent success, a zero fee rate, and a SIGSEGV respectively). For the same reason the suite's own
  `CheckFailed` is an `Exception`, and the runner fails a test if anything escaped a callback.
* `XFAIL values/bolt12-invoice-request-for-an-offer-on-another-chain`, `XFAIL
  values/bolt12-recipient-side-by-hand` - gaps in the collapsed BOLT 12 builders.
* Not failures, but behaviour the tests document: a Kotlin object which references the native
  object holding it is never collected (`gc/cycle-*`, `gc/connected-socket-descriptors-*`,
  `scorer/kotlin-score-holding-its-own-handle-is-a-cycle`, `liquidity/liquidity-manager-referenced-*`);
  `destroy()` while a call is in flight is deferred and the object stays usable meanwhile
  (`gc/destroy-during-a-call-on-another-thread`); monitors obtained from `getMonitor`/`Persist`
  are snapshots (`gc/objects-received-in-callbacks-*`); a panic inside a `ChannelManager` call
  poisons it (`errors/panic-inside-*`).

Two things the harness does which an application will want to do as well:

* Kotlin trait implementations call `com.sun.jna.Native.detach(false)` (see
  `keepNativeThreadAttached`): threads spawned by native code (the BackgroundProcessor's) are
  otherwise attached to and detached from the JVM around every callback, and since callbacks nest
  (see next point) the detach fails with `JNA: could not detach thread` on stderr each time.
* Every trait object passed into native code is treated as a Kotlin implementation, even if it is a
  view of a native object (`keysManager.asEntropySource()`, `channelManager.asChannelMessageHandler()`):
  uniffi's `lower()` puts whatever it is given into its handle map. Calls between two native
  components connected this way therefore travel native -> Kotlin -> native. It works (the whole
  suite runs that way) but costs two FFI crossings and an argument round trip per call.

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
* Builder-style methods update in place and return nothing in Kotlin (`onion.withCustomTlvs(tlvs)`).
* Scorers reach routers and the BackgroundProcessor as a `MultiThreadedLockableScore` handle
  (`TestNode`'s `Parts.scorerHandle`); `BackgroundProcessor.start` takes the node's
  `LiquidityManagerSync` when it has one (`TestNode.startBackground`).
