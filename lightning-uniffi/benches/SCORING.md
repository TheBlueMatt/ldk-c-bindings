# Scorer benchmark

Path finding calls its scorer once per candidate hop, so the way scorers are mapped (see
"Scorers and lock wrappers" in the README) was chosen for what it costs there. This benchmark
measures that cost: the same routes are found with plain rust-lightning, through the uniffi API
with rust-lightning's own scorers, and with a custom scorer.

## What is measured

`examples/scoring_bench.rs` builds everything through public API, deterministically (a fixed-seed PRNG):

 * a synthetic graph of 2,500 nodes and 10,898 channels (preferential attachment: a few hubs
   with hundreds of channels, a long tail of nodes with one to three), every channel announced
   in both directions with pseudo-random capacities (200k to 13M sat), fees, CLTV deltas and
   HTLC limits;
 * a `ProbabilisticScorer` warmed up by 400 routed payments with pseudo-random outcomes (it
   ends up with liquidity data on about 3,200 channels);
 * 200 queries (random payer, payee and an amount between 10k and 2M sat, MPP allowed), of which
   184 have a route.

Each mode reads its own copy of the graph and scorer back from the same serialized bytes (a
freshly deserialized graph is laid out differently in memory from one built channel by channel,
which alone is worth a few percent), finds all 200 routes per round, and the modes take turns
within each round; the best round of each counts. Every mode must find the same routes (the
route count and the fee total are compared).

| mode | what runs |
|------|-----------|
| (a)  | plain rust-lightning: `find_route` with a `ProbabilisticScorer`, a native no-op `Logger` |
| (a') | plain rust-lightning's `find_route` instantiated with the generated dispatch enum (`ScoreImpl::ProbabilisticScorer`) - the cost of the enum's `match` by itself |
| (b)  | the uniffi API: the exported `find_route` with the scorer's handle (an `AnyScore`, which is rust-lightning's `MultiThreadedLockableScore`), mapped objects for every argument, and an implementation of the uniffi `Logger` trait in its handle |
| (a0), (b0) | the same as (a) and (b) with `FixedPenaltyScorer(0)` |
| (c') | the uniffi API with a zero-penalty implementation of the uniffi `Score` trait written in Rust: every lookup pays the adapter's argument conversions and a `dyn` call, but no foreign-language call |
| (c)  | the uniffi API from Python with a zero-penalty scorer written in Python |

(b), (b0) and (c') are called from Rust in `scoring_bench.rs` (the uniffi API as the foreign-language
bindings call it, minus the FFI crossing) and (b), (b0) and (c) from Python in `scoring.py`,
with a Python `Logger`. Zero-penalty scorers explore exactly like `FixedPenaltyScorer(0)`, so
(c') − (b0) and (c) − (b0) are what the custom scorer's lookups cost.

Note that everything links the rust-lightning the bindings are built against, ie with
`--cfg=c_bindings` (which, among other things, formats every log record eagerly). (a) is
therefore "plain Rust against the bindings' build of rust-lightning", not a stock build.

## Running it

```sh
cd lightning-uniffi
# The Rust half; also writes the graph, scorer and queries for the Python half
LDK_SCORING_BENCH_DIR=/tmp/ldk-scoring RUSTFLAGS="--cfg=c_bindings" cargo run --release --features=std --example scoring_bench
# The Python half, against a release build of the library
RUSTFLAGS="--cfg=c_bindings" cargo build --release --features=std
uniffi-bindgen generate --library target/release/libldk_uniffi.so --language python --out-dir /tmp/ldk-py
ln -sf $PWD/target/release/libldk_uniffi.so /tmp/ldk-py/libldk_uniffi.so
PYTHONPATH=/tmp/ldk-py python3 benches/scoring.py /tmp/ldk-scoring
```

(As for any manual build, `Cargo.toml`'s rust-lightning dependencies must point at the checkout
the sources were generated from.)

## Results

Recorded on an Intel Core i9-14900K (a VM shared with other builds at the time; both halves
pinned to one core with `taskset`), rustc 1.85.1, Python 3.13.5, rust-lightning 0.3-rc5 with the
bindings patches.

| mode | µs per route | vs native |
|------|-------------:|----------:|
| (a)  native, `ProbabilisticScorer`                            | 11,151 | |
| (a') native `find_route`, dispatch enum                       | 11,165 | +0.1% |
| (b)  uniffi API from Rust, `ProbabilisticScorer` handle       | 11,008 | −1.3% |
| (b)  uniffi API from Python, `ProbabilisticScorer` handle     | 11,800 | +5.8% |
| (a0) native, `FixedPenaltyScorer(0)`                          |  4,631 | |
| (b0) uniffi API from Rust, `FixedPenaltyScorer(0)` handle     |  4,611 | −0.4% |
| (b0) uniffi API from Python, `FixedPenaltyScorer(0)` handle   |  5,032 | +8.7% |
| (c') uniffi API from Rust, Rust implementation of `Score`     |  6,467 | +39.6% over (a0) |
| (c)  uniffi API from Python, Python implementation of `Score` | 272,491 (first 40 queries; (b0) on the same: 4,791) | 57x (b0) |

 * **Built-in scorers cost nothing measurable.** The dispatch enum and the uniffi API called
   from Rust are within ±1.5% of plain rust-lightning, in either direction, which is the noise
   of the measurement (unpinned runs on the same machine moved every row by more than that;
   (a) itself ranged from 11.2 to 12.9 ms). A route computation takes the scorer's lock once
   and then makes about 26,000 scorer lookups, each a predictable branch into the same native
   code.
 * **From Python the same holds within a few percent.** (b) from Python measured between 11.3
   and 12.0 ms in four of five runs (and 14.8 ms in one taken while other builds were loading
   the machine), ie from −3% to +6% of (a). What the foreign language adds per route by
   construction - building the two parameter objects, the call itself, and the logger (below)
   - comes to tens of microseconds against 11 ms; the rest of the difference in the table is
   run-to-run variation.
 * **The logger is not a factor in route finding.** One route computation hands 17.2 records
   to the `Logger` on average (the router's: the scorer logs nothing while scoring). Handing
   one record to a Python logger costs about 1.8 µs more than handing it to one written in
   Rust (timed on `debug_log_liquidity_stats`, which logs 3,184 records per call: 1.4 µs per
   record natively, formatting included), ie about 31 µs per route or **0.26% of (b)**.
 * **A custom scorer pays per lookup.** The adapter's conversions - the `CandidateRouteHop`
   Record (two or three `NodeId` objects and a `RoutingFees` object), the `ChannelUsage`
   object, and a clone of the `ProbabilisticScoringFeeParameters` into an object of its own -
   cost **71 ns per lookup** when the scorer is written in Rust against the uniffi trait
   (+40% on this graph with a scorer which itself does nothing). Calling into Python costs
   **10.7 µs per lookup** on top, 150 times the conversions: 25,000 lookups make a route take
   0.27 s instead of 5 ms. For a foreign-language scorer the argument conversions (including
   the parameter clone) are therefore noise; what matters is the number of calls, which only a
   coarser interface than rust-lightning's per-hop one could reduce.

The Rust half was run again (pinned, same machine) once `lightning-liquidity` and the
held-by-value and view rules for generic objects had joined the bindings: (a) 11,328 µs, (a')
11,164 (−1.5%), (b) 11,167 (−1.4%), (a0) 4,643, (b0) 4,662 (+0.4%), (c') 6,566, and 73 ns of
adapter conversions per lookup - unchanged within the noise.

Both halves were run once more, against the crate before and after every trait slot became a
handle over a dispatch enum (which renamed the scorer's handle to `AnyScore` and put the logger
behind the `Logger` handle's `match`, and changed nothing else on this path): see "The scorer
rows" in `TRAIT-SLOTS.md` - no difference beyond the noise of a machine which was busier than
when the table above was recorded.
