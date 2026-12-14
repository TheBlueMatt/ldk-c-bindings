#!/usr/bin/env python3
"""The Python half of the scorer route-finding benchmark (see SCORING.md).

Runs the queries `examples/scoring_bench.rs` wrote to the directory given as the first argument
(`LDK_SCORING_BENCH_DIR`) through the generated Python bindings (which must be importable, ie
`PYTHONPATH` must hold the generated `ldk.py` and `libldk_uniffi.so` of a **release** build):
with rust-lightning's own scorers through their handles, and with a trivial scorer written in
Python.
"""
import sys, time
import ldk

ROUNDS = 5
bench_dir = sys.argv[1]

class NoLog(ldk.Logger):
    def log(self, record): pass

class CountingLogger(ldk.Logger):
    def __init__(self): super().__init__(); self.records = 0
    def log(self, record): self.records += 1

class ZeroScore(ldk.Score):
    """No penalty for anything (so the pathfinder explores exactly as with FixedPenaltyScorer(0))."""
    def __init__(self): super().__init__(); self.lookups = 0
    def channel_penalty_msat(self, candidate, usage, score_params):
        self.lookups += 1
        return 0
    def payment_path_failed(self, path, short_channel_id, duration_since_epoch): pass
    def payment_path_successful(self, path, duration_since_epoch): pass
    def probe_failed(self, path, short_channel_id, duration_since_epoch): pass
    def probe_successful(self, path, duration_since_epoch): pass
    def time_passed(self, duration_since_epoch): pass
    def write(self): return b""

logger = CountingLogger()
logger_handle = ldk.AnyLogger(logger)
graph = ldk.NetworkGraph.read(open(bench_dir + "/graph.bin", "rb").read(), logger_handle)
scorer = ldk.ProbabilisticScorer.read(open(bench_dir + "/scorer.bin", "rb").read(), ldk.ProbabilisticScoringDecayParameters.default(), graph, logger_handle)
queries = [(bytes.fromhex(payer), bytes.fromhex(payee), int(amount_msat))
           for payer, payee, amount_msat in (line.split() for line in open(bench_dir + "/queries.txt"))]
fee_params = ldk.ProbabilisticScoringFeeParameters.default()
seed = bytes([7]) * 32

def time_routes(handle, log, rounds=ROUNDS, limit=None):
    best, found, fees = None, 0, 0
    qs = queries[:limit] if limit else queries
    for _ in range(rounds):
        found = fees = 0
        start = time.perf_counter()
        for payer, payee, amount_msat in qs:
            params = ldk.RouteParameters.from_payment_params_and_value(ldk.PaymentParameters.for_keysend(payee, 42, True), amount_msat)
            try:
                route = ldk.find_route(payer, params, graph, None, log, handle, fee_params, seed)
            except ldk.StrError:
                continue
            found += 1; fees += route.get_total_fees()
        elapsed = time.perf_counter() - start
        best = elapsed if best is None else min(best, elapsed)
    return best / len(qs) * 1e6, found, fees, len(qs)

def report(name, res):
    print("%-62s %12.1f %8d %16d" % (name, res[0], res[1], res[2]))
    return res[0]

print("%-62s %12s %8s %16s" % ("mode", "us/route", "routes", "total fees msat"))
prob_handle = scorer.as_score()
logger.records = 0
res = time_routes(prob_handle, logger_handle)
records = logger.records / (res[3] * ROUNDS)
py_prob = report("(b)  Python, ProbabilisticScorer handle, Python logger", res)
fixed_handle = ldk.FixedPenaltyScorer.with_penalty(0).as_score()
py_fixed = report("(b0) Python, FixedPenaltyScorer(0) handle, Python logger", time_routes(fixed_handle, logger_handle))
zero = ZeroScore()
# (far slower, so fewer queries and rounds)
res = time_routes(ldk.AnyScore(zero), logger_handle, rounds=2, limit=40)
lookups = zero.lookups / (res[3] * 2)
py_zero = report("(c)  Python, Python `Score` (0 penalty), first %d queries" % res[3], res)
py_fixed_sub = report("(b0) Python, FixedPenaltyScorer(0) handle, first %d queries" % res[3], time_routes(fixed_handle, logger_handle, limit=res[3]))

# What handing one record to a Python logger costs: the scorer logs one record per channel it has
# data on, which the Rust half timed with a logger implemented in Rust (so what remains after
# subtracting that is the call into Python, including making and freeing the Record object)
rust_prob, rust_fixed, rust_record_ns, rust_native = [float(x) for x in open(bench_dir + "/rust.txt").read().split()]
before = logger.records
start = time.perf_counter()
for _ in range(20): scorer.debug_log_liquidity_stats()
record_us = (time.perf_counter() - start) * 1e6 / (logger.records - before) - rust_record_ns / 1000

print()
print("(b) Python vs (a) native Rust (%.1f us/route):               %+.1f%%" % (rust_native, (py_prob / rust_native - 1) * 100))
print("(b) Python vs (b) uniffi API called from Rust (%.1f):       %+.1f us/route" % (rust_prob, py_prob - rust_prob))
print("logger records per route:                                     %.1f" % records)
print("cost of handing one record to a Python logger:                %.1f us" % record_us)
print("  => Python logger calls per route:                           %.0f us, %.2f%% of (b)" % (records * record_us, records * record_us / py_prob * 100))
print("Python scorer lookups per route:                              %.0f" % lookups)
print("cost per Python scorer lookup, (c)-(b0):                      %.1f us" % ((py_zero - py_fixed_sub) / lookups))
print("(c) vs (b0) on the same queries:                              %.0fx" % (py_zero / py_fixed_sub))
