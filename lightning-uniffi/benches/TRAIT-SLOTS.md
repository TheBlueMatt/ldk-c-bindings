# Trait slot benchmark

rust-lightning's parts call each other through traits, and a node built from these bindings
fills most of those trait slots with rust-lightning's own implementations. How "some
implementation of a trait" crosses the FFI decides what such a call costs (see "Traits: handles
and dispatch enums" in the README): passed as a uniffi trait object, a native implementation is
called back *through the foreign language* on every call; held by the trait's handle, it is
called natively. This benchmark shows the difference: what calls are made into the foreign
language, and what that does to gossip handling and payments driven from Python.

"Before" is the crate as generated before trait handles (commit `ffb4334`: every trait slot
filled by the trait's adapter, native objects passed as `x.as_<trait>()` trait objects), "after"
the crate as generated now. Both are built from the same rust-lightning with the same flags.

## What is measured

`benches/trait_slots.py` builds two nodes from Python with everything rust-lightning provides in
every slot which takes it (`KeysManager` as entropy source, node signer and signer provider,
`ChainMonitor` as the `chain::Watch`, `DefaultRouter`, `DefaultMessageRouter`, `P2PGossipSync`,
`OnionMessenger`, `ChannelManager` as the channel/offers/async-payments message handler and node
id look-up) and Python implementations only of what has no native one: `Logger`, `FeeEstimator`,
`BroadcasterInterface`, `Persist`, `SocketDescriptor` (an in-memory "network") and
`EventHandler`. The same script runs against both versions of the bindings (it wraps its
implementations in handles where those exist). It then

 1. **counts the calls into Python** while the nodes connect, open (and confirm) a channel, and
    make one payment. Every call of a foreign trait implementation goes through one function of
    the generated Python module, which the script instruments: calls are counted per trait and
    split into calls of a *Python implementation* and calls of a *Rust-backed object through
    Python* - a native object which native code reached by way of the foreign language.
 2. **gossip**: one node's graph is filled with N = 2,000 channels (announcements and both
    channel updates each, properly signed), a fresh node connects to it and requests a full
    sync: the announcements and updates are sent by the first node's `PeerManager` (asking its
    `P2PGossipSync` for each) and received by the second's (handing each to its
    `P2PGossipSync`, which verifies the signatures and adds them to its graph). The time is
    that of the whole exchange, divided by the 6,000 messages.
 3. **payments**: M = 200 payments are sent over the channel, one after another, each driven
    to completion (`send_payment`, the commitment dance over the in-memory sockets, the payee's
    `PaymentClaimable` -> `claim_funds`, the payer's `PaymentSent`).

`examples/trait_slot_bench.rs` measures one call natively (no FFI, no Python): a cheap trait
method on the native object, through the handle holding that object (which is what native code
given the handle does), and through the handle holding an implementation of the uniffi trait
written in Rust (what any foreign implementation costs before the foreign language itself).

## Running it

```sh
cd lightning-uniffi
RUSTFLAGS="--cfg=c_bindings" cargo build --release --features=std
uniffi-bindgen generate --library target/release/libldk_uniffi.so --language python --out-dir /tmp/ldk-py
ln -sf $PWD/target/release/libldk_uniffi.so /tmp/ldk-py/libldk_uniffi.so
PYTHONPATH=/tmp/ldk-py python3 benches/trait_slots.py 2000 200 3
RUSTFLAGS="--cfg=c_bindings" cargo run --release --features=std --example trait_slot_bench
```

(As for any manual build, `Cargo.toml`'s rust-lightning dependencies must point at the checkout
the sources were generated from.)

## Results

Recorded on an Intel Core i9-14900K, rustc 1.85.1, Python 3.13.5, rust-lightning 0.3-rc5 with
the bindings patches, release builds of both versions with the same flags. The machine is a VM
which was shared with other builds while these were taken (load average between 5 and 9, on 32
cores), so each process was pinned to one core with `taskset` and the two versions were run
alternately, three times each; the timings below give every round's spread. The call counts are
exact; those of calls through Python were the same in every run made, those of the Python
implementations in all but one (which made 301 such calls instead of 295 while the channel was
opened; which implementation the six extra calls went to was not recorded).

The bindings have since been rebased onto later generator work (`clone()`, `Deref` methods,
monitor views, the naming rules; `0.2` at `ece3528`). The call counts were taken again on
that state and are unchanged; the timings and sizes below are those of the run described
here and were not taken again.

### Calls into Python

| while | calls of Python implementations (before = after) | calls of Rust objects through Python, before | after |
|-------|-----------------------:|-------:|------:|
| connecting the two nodes (noise handshake, `init`, gossip filter) | 75 | 121 | **0** |
| opening and confirming a channel | 295 | 297 | **0** |
| one payment, sent and claimed | 343 | 231 | **0** |
| syncing 2,000 channels (6,000 gossip messages) | 77,795 | 99,130 | **0** |

The calls of Python implementations are the unavoidable ones - `Logger.log`,
`FeeEstimator.get_est_sat_per_1000_weight`, `Persist`, `SocketDescriptor.send_data`/`hash`/`eq`,
`EventHandler.handle_event`, `BroadcasterInterface.broadcast_transactions` - and are identical
before and after, call for call, which also shows the two versions do the same work. The
"through Python" calls were, by slot, for the payment: `RoutingMessageHandler` 51 (mostly
`processing_queue_high`, asked for every message read), `ChannelMessageHandler` 35,
`OnionMessageHandler` 34, `Watch` 32, `EcdsaChannelSigner` 19, `OffersMessageHandler`,
`AsyncPaymentsMessageHandler` and `SendOnlyMessageHandler` 17 each, `EntropySource` 4,
`NodeSigner` 4, `Router` 1; for the gossip sync: `RoutingMessageHandler` 39,153,
`ChannelMessageHandler` 16,767, `OnionMessageHandler` 14,404, `OffersMessageHandler` and
`AsyncPaymentsMessageHandler` 8,017 each, `SendOnlyMessageHandler` 6,387, `Watch` 6,381. Each of
them converted its arguments to their mapped objects, called a method of a Python proxy object
under the GIL, converted them back to call the native object, and did the same in reverse for
what it returned - a `ChannelAnnouncement` or `ChannelMonitorUpdate` cloned into an object of its
own on the way.

### Time

| | before | after | ratio |
|---|---:|---:|---:|
| payment over one channel, µs per payment (9 rounds of 200: median, min - max) | 8,396 (7,863 - 9,346) | 4,137 (3,984 - 4,403) | **2.0x** |
| gossip sync, µs per message (9 rounds of 6,000: median, min - max) | 346.6 (327.6 - 397.3) | 141.8 (133.7 - 151.1) | **2.4x** |

Both are end-to-end times of a Python-driven exchange in one process, so what remains "after"
is rust-lightning's own work (the signature checks of the gossip, the commitment signing and
the state machine of a payment), the Python driver (the in-memory sockets and the event loop of
the script) and the Python implementations called above: 343 calls into Python per payment and
13 per gossip message are still made, most of them `Logger.log` (rust-lightning builds its log
records eagerly when built for bindings) and the socket's `hash`/`eq`. A logger which is not
written in the foreign language would be the next thing to save on.

### One call, natively

`examples/trait_slot_bench.rs`, three runs, pinned (5 million calls per round, best of 7):

| call | native object | through the handle holding it |
|------|--------------:|-----------------------------:|
| `NodeSigner::get_node_id` on a `KeysManager` (a value object: the handle takes its `RwLock` for reading) | 0.2 ns | 11.7 - 13.8 ns |
| `RoutingMessageHandler::processing_queue_high` on a `P2PGossipSync` (an `Arc`-held object) | 9.2 - 9.6 ns | 9.3 - 9.6 ns |

`get_node_id` returns a stored key (the native call is inlined to nearly nothing), so the first
row is the whole cost of the dispatch for a value object: the `match` and one uncontended read
lock and unlock, about 12 ns. For an object sharing its native value in an `Arc` - everything on
the hot paths above: `ChannelManager`, `P2PGossipSync`, `ChainMonitor`, `OnionMessenger`,
`DefaultRouter` - the `match` is not measurable. The same `get_node_id` through a handle
holding an implementation of the uniffi `NodeSigner` trait written in Rust (which forwards to
the native handle) took 12.1 - 12.8 ns: for a method whose arguments convert without
allocating, the adapter and its `dyn` call cost about a nanosecond, and what a foreign
implementation costs is the foreign call itself (and, for object arguments, their conversion:
see `SCORING.md`, where the scorer's three object arguments cost 70 - 90 ns per call).

### The scorer rows

The scorer benchmark (`SCORING.md`) was run again on both versions, alternately, on the same
(busy) machine. Within each run the rows are measured in turn round by round, so the ratios
within a run are more meaningful than the absolute times, which moved by more than 20% between
runs:

| run | (a) native, µs/route | (a') dispatch enum vs (a) | (b) uniffi from Rust vs (a) | (b0) vs (a0) | (c') conversions per lookup |
|-----|---------:|------:|------:|------:|------:|
| before, 1 | 13,690 | +4.8% | +9.4% | +4.4% | 89 ns |
| before, 2 | 12,989 | +0.2% | +7.4% | -1.6% | 87 ns |
| before, 3 | 14,860 | -6.3% | -6.3% | -6.4% | 93 ns |
| after, 1 | 12,763 | +0.5% | -2.9% | -3.6% | 86 ns |
| after, 2 | 15,574 | -1.4% | -1.6% | -9.5% | 79 ns |
| after, 3 | 11,841 | +1.3% | -1.2% | -0.8% | 73 ns |

From Python (three runs each): (b) with the `ProbabilisticScorer` handle took 14,458 / 16,613 /
16,672 µs per route before and 14,730 / 13,960 / 12,705 after; (b0) with `FixedPenaltyScorer(0)`
5,693 / 7,282 / 5,854 before and 6,389 / 5,770 / 5,454 after; a Python `Score` 11.6 / 11.8 /
12.0 µs per lookup before and 12.0 / 11.4 / 11.1 after. The scorer path is unchanged by trait
handles (its dispatch enum and handle were there before, only named differently; the logger it
is given is now reached through the `Logger` handle's `match`), and nothing in these numbers
says otherwise: the differences between the versions are smaller than those between two runs
of the same version. (The machine ran out of memory at some point while the Rust runs were
being taken; which of them that touched is not known, and they are reported as measured. The
Python (b) rows are computed from the difference to the Rust half which the script prints.)

### Size and build time

| | before | after | |
|---|---:|---:|---:|
| generated sources, lines (bytes) | 60,688 (3,343,253) | 63,987 (3,566,315) | +5.4% (+6.7%) |
| debug `libldk_uniffi.so` (stripped) | 352,981,080 (78,240,088) | 364,391,648 (80,226,648) | +3.2% (+2.5%) |
| release `libldk_uniffi.so` (stripped) | 43,305,496 (36,567,368) | 44,138,728 (37,275,976) | +1.9% (+1.9%) |
| debug `libldk_uniffi.a` | 810,845,514 | 843,472,864 | +4.0% |
| release `libldk_uniffi.a` | 143,255,120 | 144,710,692 | +1.0% |
| building the crate itself, debug (dependencies built, crate cleaned) | 83.5 s | 82.1 s | |
| building the crate itself, release | 172.0 s | 171.7 s | |

(One build each, on the shared machine, without a job limit: the build times are the same to
within what a second measurement would differ by.) The 48 `*AdapterRef` types and their
`unsafe` pointer casts are gone; each trait gained its dispatch enum and handle, and each
object's `impl` of every uniffi trait it implements natively was replaced by one arm per
method in the trait's enum.
