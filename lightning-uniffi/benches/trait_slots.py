"""What filling trait slots with native objects costs, measured from Python (see TRAIT-SLOTS.md).

Two nodes are built from the bindings with everything rust-lightning provides (KeysManager,
ChainMonitor, DefaultRouter, DefaultMessageRouter, P2PGossipSync, OnionMessenger, ChannelManager,
PeerManager) in every trait slot which takes one, and Python implementations only where there is
no native one (Logger, FeeEstimator, BroadcasterInterface, Persist, SocketDescriptor,
EventHandler). Then:

 1. calls: every call rust-lightning makes into Python while the nodes connect, open a channel
    and make a payment is counted, by trait, split into calls of a Python implementation and
    calls of a Rust-backed object through Python (native -> Python -> native);
 2. gossip: N channel announcements (and 2N channel updates) are synced from one node's
    P2PGossipSync to the other's through their PeerManagers;
 3. payments: M payments are sent over the channel and claimed, one after another.

usage: PYTHONPATH=<dir with ldk.py and the library> python3 trait_slots.py [N channels] [M payments] [rounds]

The script runs against the bindings as they were before trait handles (uniffi trait objects in
every slot) as well, which is what its results are compared with.
"""
import ldk, os, struct, sys, time, hashlib, datetime

N_CHANNELS = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
N_PAYMENTS = int(sys.argv[2]) if len(sys.argv) > 2 else 200
ROUNDS = int(sys.argv[3]) if len(sys.argv) > 3 else 3

# Whether the bindings have trait handles (`Any<Trait>` objects): implementations are wrapped in
# them, where the bindings before them took the implementation itself.
HANDLES = hasattr(ldk, "AnyLogger")
def wrap(trait, implementation):
    return getattr(ldk, "Any" + trait)(implementation) if HANDLES else implementation

# ---- counting the calls made into Python
# Every call of a foreign trait implementation goes through one of two functions of the generated
# module, with a closure which names the trait and method and holds the object called.
CALLS = {}
COUNTING = [False]
def count_calls(orig):
    def counted(call_status, make_call, *rest):
        if COUNTING[0]:
            trait, method = make_call.__qualname__.split(".")[:2]
            obj = make_call.__closure__[make_call.__code__.co_freevars.index("uniffi_obj")].cell_contents
            # (objects implemented in Rust are instances of generated classes holding a pointer)
            kind = "rust" if hasattr(obj, "_pointer") else "python"
            key = (trait.replace("_UniffiTraitImpl", ""), kind)
            CALLS.setdefault(key, {}).setdefault(method, 0)
            CALLS[key][method] += 1
        return orig(call_status, make_call, *rest)
    return counted
ldk._uniffi_trait_interface_call = count_calls(ldk._uniffi_trait_interface_call)
ldk._uniffi_trait_interface_call_with_error = count_calls(ldk._uniffi_trait_interface_call_with_error)

# ---- the Python implementations (of what rust-lightning has no implementation of)
class Logger(ldk.Logger):
    def log(self, record): pass
class FeeEst(ldk.FeeEstimator):
    def get_est_sat_per_1000_weight(self, target): return 253
class Broadcaster(ldk.BroadcasterInterface):
    def __init__(self): super().__init__(); self.txs = []
    def broadcast_transactions(self, txs): self.txs.extend(txs)
class Persister(ldk.Persist):
    def persist_new_channel(self, name, monitor): return ldk.ChannelMonitorUpdateStatus.COMPLETED
    def update_persisted_channel(self, name, update, monitor): return ldk.ChannelMonitorUpdateStatus.COMPLETED
    def archive_persisted_channel(self, name): pass
    def get_and_clear_completed_updates(self): return []
class Events(ldk.EventHandler):
    def __init__(self): super().__init__(); self.events = []
    def handle_event(self, event): self.events.append(event)
class Sock(ldk.SocketDescriptor):
    _next = 1
    def __init__(self, net): super().__init__(); self.id = Sock._next; Sock._next += 1; self.net = net; self.peer = None; self.pm = None
    def send_data(self, data, continue_read):
        self.net.queue.append((self.peer, bytes(data))); return len(data)
    def disconnect_socket(self): pass
    def eq(self, other): return self.id == other.hash()
    def hash(self): return self.id
class Net:
    def __init__(self): self.queue = []; self.pms = []; self.bytes = 0
    def pump(self):
        while True:
            while self.queue:
                sock, data = self.queue.pop(0)
                self.bytes += len(data)
                sock.pm.read_event(sock.handle, data)
                sock.pm.process_events()
            for pm in self.pms: pm.process_events()
            if not self.queue: break

class Node:
    def __init__(self, seed_byte):
        now = int(time.time())
        self.broadcaster = Broadcaster()
        self.logger = wrap("Logger", Logger()); self.fee = wrap("FeeEstimator", FeeEst())
        self.bc = wrap("BroadcasterInterface", self.broadcaster); self.persister = wrap("Persist", Persister())
        self.km = ldk.KeysManager(bytes([seed_byte] * 32), now, 0, True)
        self.chain_mon = ldk.ChainMonitor(None, self.bc, self.logger, self.fee, self.persister, self.km.as_entropy_source(), self.km.as_node_signer().get_peer_storage_key(), False)
        self.graph = ldk.NetworkGraph("regtest", self.logger)
        self.scorer = ldk.ProbabilisticScorer(ldk.ProbabilisticScoringDecayParameters.default(), self.graph, self.logger)
        scorer_handle = self.scorer.as_score() if HANDLES else self.scorer.as_multi_threaded_lockable_score()
        self.router = ldk.DefaultRouter(self.graph, self.logger, self.km.as_entropy_source(), scorer_handle, ldk.ProbabilisticScoringFeeParameters.default())
        self.msg_router = ldk.DefaultMessageRouter(self.graph, self.km.as_entropy_source())
        self.cm = ldk.ChannelManager(self.fee, self.chain_mon.as_watch(), self.bc, self.router.as_router(), self.msg_router.as_message_router(), self.logger,
            self.km.as_entropy_source(), self.km.as_node_signer(), self.km.as_signer_provider(), ldk.UserConfig.default(),
            ldk.ChainParameters("regtest", ldk.BlockLocator.from_network("regtest")), now)
        self.gossip = ldk.P2pGossipSync(self.graph, None, self.logger)
        self.om = ldk.OnionMessenger(self.km.as_entropy_source(), self.km.as_node_signer(), self.logger, self.cm.as_node_id_look_up(), self.msg_router.as_message_router(),
            self.cm.as_offers_message_handler(), self.cm.as_async_payments_message_handler(), None, None)
        handler = ldk.MessageHandler(self.cm.as_channel_message_handler(), self.gossip.as_routing_message_handler(), self.om.as_onion_message_handler(), None, self.chain_mon.as_send_only_message_handler())
        self.pm = ldk.PeerManager(handler, now, os.urandom(32), self.logger, self.km.as_node_signer())
    def events(self):
        handler = Events(); self.cm.as_events_provider().process_pending_events(wrap("EventHandler", handler)); return handler.events

def connect(net, a, b):
    sa, sb = Sock(net), Sock(net)
    sa.peer, sb.peer, sa.pm, sb.pm = sb, sa, a.pm, b.pm
    sa.handle, sb.handle = wrap("SocketDescriptor", sa), wrap("SocketDescriptor", sb)
    net.pms = [a.pm, b.pm]
    initial = a.pm.new_outbound_connection(b.cm.get_our_node_id(), sa.handle, None)
    b.pm.new_inbound_connection(sb.handle, None)
    net.queue.append((sb, bytes(initial)))
    net.pump()

# ---- a channel without a chain: the funding transaction spends a made-up output, and so are the blocks confirming it
def txout(value_sats, script): return struct.pack("<Q", value_sats) + bytes([len(script)]) + bytes(script)
def segwit_tx(outputs):
    return (struct.pack("<i", 2) + b"\x00\x01" + b"\x01" + bytes([1] * 32) + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xfffffffd)
        + bytes([len(outputs)]) + b"".join(outputs) + b"\x01\x01\x01" + struct.pack("<I", 0))
def header(prev_hash, when, nonce): return struct.pack("<i", 0x20000000) + prev_hash + bytes(32) + struct.pack("<III", when, 0x207fffff, nonce)
def open_channel(net, a, b, value_sats):
    a.cm.create_channel(b.cm.get_our_node_id(), value_sats, 0, bytes(16), None, None)
    net.pump()
    for ev in b.events():
        if ev.is_open_channel_request(): b.cm.accept_inbound_channel(ev.temporary_channel_id, ev.counterparty_node_id, ev.inbound_channel_request_counter, bytes(16), None)
    net.pump()
    tx = None
    for ev in a.events():
        if ev.is_funding_generation_ready():
            tx = segwit_tx([txout(ev.channel_value_satoshis, ev.output_script)])
            a.cm.funding_transaction_generated(ev.temporary_channel_id, ev.counterparty_node_id, tx)
    net.pump()
    now = int(time.time())
    for n in (a, b):
        for confirm in (n.cm.as_confirm(), n.chain_mon.as_confirm()):
            confirm.transactions_confirmed(header(bytes([1] * 32), now, 1), [ldk.TupleU64Transaction(a=0, b=tx)], 1)
            for height in range(1, 7): confirm.best_block_updated(header(bytes([height] * 32), now, height), height)
    net.pump()
    assert [ev for ev in a.events() if ev.is_channel_ready()] and [ev for ev in b.events() if ev.is_channel_ready()], "the channel did not become ready"

def pay(net, payer, payee, amount_msat, idx):
    inbound = payee.cm.create_inbound_payment(amount_msat, 3600, None, None)
    payer.cm.send_payment(inbound.a, ldk.RecipientOnionFields.secret_only(inbound.b, amount_msat), hashlib.sha256(struct.pack("<Q", idx)).digest(),
        ldk.RouteParameters.from_payment_params_and_value(ldk.PaymentParameters.from_node_id(payee.cm.get_our_node_id(), 42), amount_msat), ldk.Retry.ATTEMPTS(0))
    for _ in range(50):
        net.pump()
        payee.cm.process_pending_htlc_forwards()
        for ev in payee.events():
            if ev.is_payment_claimable(): payee.cm.claim_funds(ev.purpose.payment_preimage)
        if any(ev.is_payment_sent() for ev in payer.events()): return
    raise AssertionError("payment %d did not complete" % idx)

def report_calls(title):
    print(title)
    hops = 0
    for (trait, kind), methods in sorted(CALLS.items(), key=lambda item: (item[0][1], item[0][0])):
        total = sum(methods.values())
        if kind == "rust": hops += total
        print("  %-28s %-7s %6d   %s" % (trait, kind, total, ", ".join("%s:%d" % m for m in sorted(methods.items(), key=lambda m: -m[1])[:4])))
    print("  => calls of Python implementations: %d; calls of Rust objects through Python (native -> Python -> native): %d" % (
        sum(sum(m.values()) for (t, k), m in CALLS.items() if k == "python"), hops))
    return hops

print("bindings with trait handles:", HANDLES, "| library:", os.path.realpath(os.path.join(os.path.dirname(ldk.__file__), "libldk_uniffi.so")))

# ---- 1. calls into Python while connecting, opening a channel and paying
a, b = Node(1), Node(2)
net = Net()
CALLS.clear(); COUNTING[0] = True
connect(net, a, b)
hops_connect = report_calls("calls into Python: connecting two nodes (handshake, init, gossip filter)")
CALLS.clear()
open_channel(net, a, b, 5_000_000)
hops_open = report_calls("calls into Python: opening and confirming a channel")
CALLS.clear()
pay(net, a, b, 10_000_000, 0)
hops_pay = report_calls("calls into Python: one payment, sent and claimed")
COUNTING[0] = False
print("HOPS connect=%d open=%d payment=%d" % (hops_connect, hops_open, hops_pay))

# ---- 3. payments (on the channel just opened)
for r in range(ROUNDS):
    start = time.perf_counter()
    for i in range(N_PAYMENTS): pay(net, a, b, 1_000_000, 1 + r * N_PAYMENTS + i)
    elapsed = time.perf_counter() - start
    print("PAYMENTS round %d: %d payments, %.1f us per payment" % (r, N_PAYMENTS, elapsed * 1e6 / N_PAYMENTS))

# ---- 2. gossip: a node which knows N channels syncs them to a peer which knows none
now = int(time.time())
keys = [ldk.KeysManager(bytes([100 + i] * 32), now, 0, True) for i in range(64)]
signers = [km.as_node_signer() for km in keys]
node_ids = [s.get_node_id(ldk.Recipient.NODE) for s in signers]
chain_hash = a.graph.get_chain_hash()
def announcement(scid, i, j):
    if bytes(node_ids[i]) > bytes(node_ids[j]): i, j = j, i
    nid = lambda k: ldk.NodeId.from_pubkey(node_ids[k])
    unsigned = ldk.UnsignedChannelAnnouncement(ldk.ChannelFeatures.empty(), chain_hash, scid, nid(i), nid(j), nid(i), nid(j), b"")
    sig_i = signers[i].sign_gossip_message(ldk.UnsignedGossipMessage.CHANNEL_ANNOUNCEMENT(unsigned))
    sig_j = signers[j].sign_gossip_message(ldk.UnsignedGossipMessage.CHANNEL_ANNOUNCEMENT(unsigned))
    updates = []
    for direction, signer in ((0, signers[i]), (1, signers[j])):
        update = ldk.UnsignedChannelUpdate(chain_hash, scid, now, 1, direction, 40, 1, 1_000_000_000, 1000, 10, b"")
        updates.append(ldk.ChannelUpdate(signer.sign_gossip_message(ldk.UnsignedGossipMessage.CHANNEL_UPDATE(update)), update))
    return ldk.ChannelAnnouncement(sig_i, sig_j, sig_i, sig_j, unsigned), updates
start = time.perf_counter()
messages = []
for c in range(N_CHANNELS):
    i = c % len(keys); j = (i + 1 + (c // len(keys)) % (len(keys) - 1)) % len(keys)
    messages.append(announcement(1000 + c, i, j))
print("built and signed %d channel announcements and %d channel updates in %.1fs" % (len(messages), 2 * len(messages), time.perf_counter() - start))
for r in range(ROUNDS):
    source, sink = Node(10 + 2 * r), Node(11 + 2 * r)
    handler = source.gossip.as_routing_message_handler()
    for msg, updates in messages:
        handler.handle_channel_announcement(None, msg)
        for update in updates: handler.handle_channel_update(None, update)
    assert len(source.graph.read_only().list_channels()) == N_CHANNELS
    gnet = Net()
    CALLS.clear(); COUNTING[0] = (r == 0)
    start = time.perf_counter()
    connect(gnet, sink, source)     # (the sink asks for a full sync when it connects, which the pump then delivers)
    for _ in range(1000):
        if len(sink.graph.read_only().list_channels()) == N_CHANNELS: break
        for pm in gnet.pms: pm.timer_tick_occurred() if False else pm.process_events()
        gnet.pump()
    elapsed = time.perf_counter() - start
    COUNTING[0] = False
    synced = sink.graph.read_only().list_channels()
    assert len(synced) == N_CHANNELS, "only %d of %d channels were synced" % (len(synced), N_CHANNELS)
    if r == 0: report_calls("calls into Python: syncing %d channels" % N_CHANNELS)
    print("GOSSIP round %d: %d announcements + %d updates (%d bytes), %.1f us per message" % (r, N_CHANNELS, 2 * N_CHANNELS, gnet.bytes, elapsed * 1e6 / (3 * N_CHANNELS)))
print("DONE")
