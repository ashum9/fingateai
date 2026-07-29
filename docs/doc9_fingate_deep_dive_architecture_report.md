# 📘 Document 9: FinGate Deep-Dive Technical & Strategic Architecture Report
## "The Nginx of Finance" — Building the Unassailable Moat
### Expert Review Response — Complete Technical Blueprint

---

## PART 0 — TWO THINGS TO FIX BEFORE ANYTHING ELSE

### 0.1 Measured latency numbers are Little's Law artifacts, not gateway latency

```
Concurrency (L) = 50
Throughput (λ)  = 111,048 req/sec
Little's Law:  W = L / λ = 50 / 111,048 = 450.3 µs
Your reported p50 = 440 µs
```

Your p50 is your concurrency divided by your throughput. That is the signature of a closed-loop, saturated load test. What you measured is queue residency at saturation, not service time. If you re-run at 10 concurrent connections you will get ~90 µs p50 and identical throughput — and it will look like you made the gateway 5× faster when you changed nothing.

**Why this is dangerous:** a reviewer who knows queueing theory will spot this in 15 seconds and it re-opens the "do these people understand measurement?" question you just spent a review cycle closing.

**The fix (do this before publishing anything):**

| Wrong | Right |
|---|---|
| Closed-loop (wrk/ab style: send → wait → send) | Open-loop with a fixed arrival rate (Poisson or fixed-interval schedule) |
| Report p50 at saturation | Report a latency-vs-offered-load curve: p50/p99/p99.9 at 10%, 25%, 50%, 70%, 85%, 95% of measured saturation throughput |
| Single throughput number | Max throughput subject to an SLO ("111k req/s at p99.9 < X µs") |
| Timestamp on send | Timestamp against the intended send time (coordinated-omission correction) |

Publish it as a "latency knee curve." That single chart is worth more than every number in your current deck.

**Service demand is your real headline metric:** D = L/λ inverted gives you ~9 µs of service demand per request per connection-slot. That is a defensible, interesting number. Find it properly and own it.

### 0.2 Measured platform and target platform are architecturally incompatible

- Measured baseline: Apple Silicon M4
- SIMD target: AVX2 / AVX-512
- Kernel bypass target: io_uring / DPDK / XDP

Apple Silicon has no AVX2 (it is ARM NEON / SME), no io_uring, no XDP, no AF_XDP, no DPDK, no isolcpus, no PTP hardware clock you can discipline, and a fundamentally different scheduler and page size (16 KB). Every performance claim in the "Target" column is unreachable on the machine in the "Measured" column.

**The fix: split your performance story into two named reference platforms:**

| | REF-DEV | REF-PROD |
|---|---|---|
| Hardware | Apple M4 / any dev laptop | 2× Intel Sapphire Rapids or AMD Genoa/Turin, 128 GB, Solarflare X3522 or Intel E810 |
| OS | macOS / Linux (kqueue/epoll) | Linux 6.6+ LTS, isolcpus, nohz_full, tuned-realtime |
| Purpose | Functional correctness, CI, sandbox, DX | All published latency/throughput numbers |
| SIMD | NEON path | AVX2 baseline / AVX-512 dispatch |
| Claim rights | "runs anywhere, boots in 50 ms, 15 MB" | Every µs and ns claim |

---

## PART 1 — PERFORMANCE & LOW-LEVEL HARDWARE ACCELERATION

### 1.1 Thread-per-core, shared-nothing concurrency model

```
┌──────────────────────────────────────────────────────────────────────┐
│  CORE 0 (housekeeping — NOT isolated)                                │
│  control plane · Prometheus · WebSocket UI · config reload · WAL fsync│
└──────────────────────────────────────────────────────────────────────┘
┌────────────┐┌────────────┐┌────────────┐┌────────────┐
│  CORE 4    ││  CORE 5    ││  CORE 6    ││  CORE 7    │   isolcpus, nohz_full
│  SHARD 0   ││  SHARD 1   ││  SHARD 2   ││  SHARD 3   │   SCHED_FIFO, mlockall
│ owns:      ││ owns:      ││ owns:      ││ owns:      │
│  venue     ││  venue     ││  venue     ││  venue     │
│  sessions  ││  sessions  ││  sessions  ││  sessions  │
│  {A,B}     ││  {C}       ││  {D,E}     ││  {F}       │
│ owns:      ││            ││            ││            │
│  accounts  ││  accounts  ││  accounts  ││  accounts  │
│  hash%4==0 ││  hash%4==1 ││  hash%4==2 ││  hash%4==3 │
│ NO LOCKS · NO ATOMICS ON HOT PATH · NO CROSS-CORE SHARED MUTABLE STATE│
└────────────┘└────────────┘└────────────┘└────────────┘
```

**Rules:**
- A FIX session is owned by exactly one core for its lifetime.
- An account is owned by exactly one core. Risk counters are plain u64 — no Atomic, no Mutex.
- Cross-core communication only via SPSC ring buffers.

**Why this dominates:** Competitors are C++ codebases from 2008–2015 with a thread pool and std::mutex around session state. Every lock is a potential 10–100 µs tail event. Shared-nothing removes the entire class of tail latency.

**Rust crates:** coreaffinity, hwloc2, nix, thread-priority.

### 1.2 io_uring: the correct configuration

```rust
let mut ring = IoUring::builder()
    .setup_sqpoll(2000)
    .setup_sqpoll_cpu(shard_cpu+8)
    .setup_single_issuer()
    .setup_defer_taskrun()
    .setup_coop_taskrun()
    .build(4096)?;
```

| Feature | Kernel | What it removes | Effect |
|---|---|---|---|
| SQPOLL | 5.1 | io_uring_enter syscall (~400–700 ns) | Zero-syscall steady state |
| FIXED_FILE + register_files | 5.1 | fget/fput refcount per op | ~50–80 ns/op |
| register_buffers | 5.1 | get_user_pages per op | ~100–200 ns/op |
| RECV_MULTISHOT + buf_ring | 5.19/6.0 | One SQE per socket, forever | Eliminates SQ pressure |
| DEFER_TASKRUN + SINGLE_ISSUER | 6.0/6.1 | Task-work in IRQ context | p99.9 improvement |
| register_napi busy poll | 6.9 | Interrupt latency on RX | 3–8 µs off RX path |

**Honest trade-offs:**
- SQPOLL burns a core at 100% even when idle
- Needs kernel 6.6+; RHEL 8 is 4.18
- io_uring is banned in some environments (banks, Google) due to LPE CVE history
- Ship three backends: io_uring-full (6.6+), io_uring-basic (5.10+), epoll (anything)

**Rust choice:** Raw io-uring crate with hand-rolled thread-per-core loop (~600 lines). NOT tokio-uring or glommio.

### 1.3 Kernel bypass: a tiered strategy

```
TIER 0  Standard TCP + epoll                              ~25–60 µs   ships today
TIER 1  Tuned TCP + io_uring + NAPI busy-poll             ~10–20 µs   ships today  ← 90% of ICP
TIER 2  Kernel-bypass TCP via AMD/Solarflare Onload       ~4–8 µs     LD_PRELOAD, zero code
TIER 3  ef_vi / TCPDirect (Solarflare native API)         ~1.5–3 µs   real work, real value
TIER 4  AF_XDP + smoltcp/userspace stack                  ~2–5 µs     high risk
TIER 5  FPGA / SmartNIC offload                           ~100–500 ns Phase 4+
```

**Tier 2 — OpenOnload: highest ROI item in this entire report.**

```bash
onload --profile=latency ./fingate --config=prod.toml
```

One-line integration, 4–8 µs numbers, zero engineering risk. Ship an Onload tuning guide.

**AF_XDP: use for multicast market data (UDP, stateless), NOT for FIX order entry (TCP).**

### 1.4 eBPF/XDP: three genuinely differentiating uses

**(a) Kernel-resident kill switch — no competitor has this**

```
tc-egress BPF program on the venue-facing NIC
if kill_switch map armed: TC_ACT_SHOT (drop every outbound packet)
```

Works if userspace is hung, deadlocked, or in a page fault storm.

**Six-layer kill switch:**

| Layer | Mechanism | Latency | Works if userspace wedged? |
|---|---|---|---|
| L1 | AtomicU32 epoch per message | ~1–2 ns | No |
| L2 | Mass Cancel (35=q) | ms (venue RTT) | No |
| L3 | Logout → cancel-on-disconnect | ms | No |
| L4 | tc-egress BPF drop | ~100 ns | **Yes** |
| L5 | TCP RST + ip link set down | µs | **Yes** |
| L6 | Hardware dead-man switch (GPIO) | µs | **Yes** |

**(b) SO_REUSEPORT + eBPF socket steering** for deterministic shard affinity.

**(c) Zero-overhead USDT probes** — debug p99.9 in production, live, no restart.

### 1.5 SPSC Shared-Memory IPC: exact design

**Memory layout:**
```
memfd_create → ftruncate 2 MiB → mmap(MAP_SHARED | MAP_HUGETLB | MAP_POPULATE | MAP_LOCKED)
→ pass fd via SCM_RIGHTS over control UDS

CONTROL BLOCK (4096 B) → magic, abi_version, ring_capacity, slot_size, PIDs, epoch
PRODUCER CACHE LINE (64 B) → head: AtomicU64 (ONLY producer writes)
CONSUMER CACHE LINE (64 B) → tail: AtomicU64 (ONLY consumer writes)
SLOT ARRAY [capacity × 512 B] → per-slot seq: AtomicU64 (Vyukov/Disruptor pattern)
OVERFLOW ARENA (for rare >472 B messages)
```

**Three details everyone gets wrong:**
1. Use per-slot sequence numbers (Vyukov pattern), not just head/tail
2. Memory ordering: Release on publish, Acquire on observe. No SeqCst.
3. Adaptive spin then park — never pure spin for 100 pods

**Wait strategies:**
```rust
enum WaitStrategy {
    BusySpin,                       // <100ns wake, burns CPU — for hot pods
    SpinThenYield { spins: u32 },   // ~1µs wake — default
    SpinThenPark  { spins: u32 },   // futex; ~5–15µs wake — for cold pods
}
```

**Peer-death detection:** pidfd (instant, race-free) registered with io_uring/epoll.

### 1.6 SIMD FIX parser: exact algorithm

**Pass 1 — AVX-512 vectorized SOH delimiter scan** (64 bytes/iteration)
**Pass 2 — SWAR tag parsing** (~4 instructions for up to 8 ASCII digits)
**Pass 3 — Compile-time perfect hash** tag interning (4 KB lookup table, permanently L1)
**Pass 4 — Vectorized checksum** via _mm256_sad_epu8

**Realistic performance (REF-PROD, single core, hot cache):**

| Operation | Realistic |
|---|---|
| SOH scan, 400 B msg, AVX-512 | 12–20 ns |
| Full field index build (25 fields) | 60–120 ns |
| Extract 4 tags (35/49/56/11) | 4–8 ns |
| Checksum validate | 12–18 ns |
| **Parse total** | **~90–160 ns** |

**AVX-512 downclocking:** Runtime dispatch with startup microbenchmark that picks AVX2 vs AVX-512.

### 1.7 Memory allocation discipline

| Rule | Implementation |
|---|---|
| Zero heap allocation after warmup | Custom allocator wrapper that panic!s in test if allocation occurs while IN_HOT_PATH flag set. Run in CI. |
| Pre-allocate everything | mlockall, MAP_POPULATE, pre-fault |
| Hugepages | 2 MiB THP madvise for rings; 1 GiB explicit for resend arena |
| Bounded collections | ArrayVec, heapless, smallvec |
| No String on hot path | &[u8] + bstr |

### 1.8 OS/NIC/CPU tuning: ship as `fingate tune`

```
$ fingate tune --check
  ✓  Kernel 6.6.32 (io_uring full feature set available)
  ✓  isolcpus=4-11  nohz_full=4-11  rcu_nocbs=4-11
  ✗  intel_pstate: powersave → want: performance      [FIX]
  ✗  C-states: C6 enabled → want: intel_idle.max_cstate=1 [BOOT]
  ...
  8 issues · 6 auto-fixable · estimated p99.9 impact: 40–120 µs
```

### 1.9 Build pipeline: PGO + BOLT

```toml
[profile.release]
opt-level     = 3
lto           = "fat"
codegen-units = 1
panic         = "abort"
debug         = 1
```

PGO: 5–15% throughput. BOLT: 3–10% (iTLB/i-cache locality in the tail).

---

## PART 2 — ADVANCED ROUTING & LOAD BALANCING

### 2.1 Scoping correction: NO Smart Order Routing

Order-book-aware routing = SOR = alpha = regulated = different product. FinGate is routing infrastructure, not routing intelligence.

**Reposition:** "Sub-microsecond programmable routing plane with a plugin ABI — bring your own alpha."

### 2.2 Corrected routing pipeline (6 stages)

```
S0: CLASSIFY (~15 ns) → MsgType → priority lane. Cancels never queue behind orders.
S1: PRE-TRADE RISK (~40–90 ns) → fail-closed, BEFORE routing, always.
S2: VENUE RESOLUTION (~20 ns) → Tag 56 / Tag 100 / Tag 207 → VenueId
S3: SESSION SELECTION → HRW hash for orders, P2C+EWMA for non-order
S4: ADMISSION CONTROL (~10 ns) → Hierarchical GCRA
S5: SEQUENCE, PERSIST, TRANSMIT → WAL append → group-commit → io_uring TX
```

### 2.3 Order group key: instrument-level, not account-level

```rust
struct OrderGroupKey {
    account: AccountId,
    venue: VenueId,
    instrument: InstrumentId,  // ← the correct granularity
}
```

**Use Rendezvous (HRW) hashing** — 15 lines, no virtual nodes, natively weighted.

### 2.4 P2C scoring function with in-flight, tail penalty, and rate-awareness

### 2.5 Hierarchical GCRA rate limiting (not token buckets)

```
FIRM → VENUE → ACCOUNT → STRATEGY → MSG_CLASS
~4 ns × 4 levels = ~16 ns total
```

**Killer feature:** Per-venue rate-limit models as Venue Packs + budget API exposed to strategies.

### 2.6 Predictive latency: gradient detection, periodicity, microburst detection

**Do NOT claim ML on hot path.** Run ML on control plane at 1 Hz to update parameters.

### 2.7 Multi-tenant fairness: Deficit Round Robin with priority lanes

```
LANE 0: RISK-REDUCING (strict priority, unmetered) — cancels MUST get out
LANE 1: ORDERS (DRR across pods, weighted quantum)
LANE 2: QUERIES (best-effort, shed first under pressure)
```

---

## PART 3 — SESSION CORRECTNESS & ZERO-DATA-LOSS RELIABILITY

### 3.1 What actually needs fsync (and what doesn't)

Only **outbound MsgSeqNum high-water mark** and **outbound message bodies** (for ResendRequest). Never fsync inbound before ACKing upstream.

### 3.2 WAL design

```
SEGMENT HEADER (4 KiB) → magic, segment_id, first_seq, prev_segment_hash (BLAKE3)
RECORD (64-byte aligned) → len, crc32c, rec_type, msg_seq_num, hw_timestamp, chain_hash, payload
```

- mmap for append, fdatasync for durability
- CRC32C via hardware instruction (~120 ns for 400 B)
- BLAKE3 hash chain for tamper-evidence
- Pre-allocated segments via fallocate
- Recovery: scan from last CHECKPOINT, validate CRCs, truncate at first invalid. **<100 ms typical.**

### 3.3 Group commit: 4 configurable modes

| Mode | Added latency | Throughput | Use case |
|---|---|---|---|
| sync_per_message | +20–80 µs | ~12k–50k msg/s | Regulated equities |
| group_commit{50µs} | +0–50 µs | ~200k+ msg/s | **Default** |
| replicate_then_send | +5–15 µs | ~500k msg/s | HA pair present |
| async | +0 | Line rate | Crypto with ResetSeqNum=Y |

### 3.4 FIX session state machine: complete requirement set

Full ResendRequest, GapFill, PossDupFlag, NextExpectedMsgSeqNum(789), resend chunking, sequence too-high/too-low handling, SendingTime accuracy, heartbeat/TestRequest, logon race prevention, message ordering during resend.

**Ship a public FIX conformance report.**

### 3.5 ⭐ Deterministic Simulation Testing (DST)

**The highest-leverage engineering investment in this report.**

Virtualize everything: clock, RNG, network, disk. Run millions of simulated trading days in CI with fault injection:

```
Network:   partition · reorder · duplicate · delay · RST mid-message
Venue:     seqnum gap · unsolicited ResendRequest · out-of-order ExecReport
Disk:      fsync fails · torn write · ENOSPC
Process:   SIGKILL at instruction N · double-start (split brain) · clock jump
```

**Invariants checked after every event:**
- No outbound MsgSeqNum reused or skipped
- No acknowledged order ever lost
- No order sent twice without PossDupFlag=Y
- No risk limit ever exceeded

**Marketing:** "FinGate has executed 4.2 billion simulated trading hours across 11 million injected fault scenarios, with every failure reproducible from a seed."

**Rust tooling:** madsim, turmoil, shuttle, loom, proptest, cargo-fuzz, kani, miri.

### 3.6 HA: active-passive with fencing

**Key insight:** The exchange session is itself a distributed lock. You only need consensus for sequence number handover.

**Split-brain prevention — 5 layers:**

| Layer | Mechanism |
|---|---|
| 1 | Monotonic fencing token from lease store |
| 2 | Lease expiry > detection time |
| 3 | The venue itself (rejects second logon) |
| 4 | STONITH (IPMI/PDU power-off) |
| 5 | eBPF egress fence |

**Honest failover timing:**
- Detection: 2–10 ms
- Fencing: 5–50 ms
- TCP connect: 0.1–5 ms
- **Venue logon: 50 ms – 30 s (THIS DOMINATES)**

### ⭐ Hot Binary Upgrade (Zero-Downtime)

```
New binary inherits listening sockets via SCM_RIGHTS
Attaches to SAME shm rings and WAL mmap — no state copy
Old process transfers venue socket fds + serialized session state
TCP sessions to venue: NEVER DROPPED
Strategy pod connections: NEVER DROPPED
Downtime: <5 ms
```

**Put in competitive matrix:** "Hot binary upgrade with zero session loss: ✗ ✗ ✗ ✗ ✓"

---

## PART 4 — PRE-TRADE RISK & REGULATORY COMPLIANCE

### 4.1 Regulatory map

SEC Rule 15c3-5, MiFID II RTS 6, RTS 25, SEC 17a-4, CAT, CME Rule 575.

### 4.2 Risk engine architecture

```rust
#[repr(C, align(64))]
struct AccountRiskState {
    net_position: i64,        // scaled integer, NEVER f64
    gross_notional: i64,
    open_order_count: u32,
    working_qty: u32,
    gcra_orders: Gcra,        // 24 bytes
    flags: u32,               // KILLED | RESTRICTED | LIQUIDATE_ONLY
    limit_set_idx: u32,
}
```

**11 branchless checks in ~65–90 ns.** Reject mask returns EVERY reason the order failed.

**Design rules:** Fixed-point only, dense integer IDs, saturating arithmetic, fail-closed always, overflow-checks=true in release for risk crate.

### 4.3 Self-match prevention + duplicate ClOrdID detection (Bloom filter, ~12 ns)

### 4.4 Six-layer kill switch (see §1.4)

- Kill switch control plane must not depend on data plane
- Arming is a ritual (two-person authorization)
- Graduated scope: Global → venue → desk → account → strategy → instrument
- `fingate killswitch --drill` with weekly CI schedule

### 4.5 Audit trail: BLAKE3 hash chain + Ed25519 signed checkpoints + RFC 3161 TSA + S3 Object Lock (WORM)

---

## PART 5 — DEVELOPER EXPERIENCE & OBSERVABILITY

### 5.1 Kubernetes Operator (kube-rs)

CRDs: `Venue`, `RiskPolicy`, `FinGateCluster` with validating admission webhook.

### 5.2 Client SDK — the real DX unlock

```rust
let gw = fingate::connect(Transport::SharedMem { name: "fingate.default" })?;
let sess = gw.session("coinbase-prime-prod").await?;
let id = sess.send(NewOrder { ... })?;  // ~300 ns to the ring
```

Ship in Rust, C, C++, Python, Java, Go. Plus pure FIX passthrough.

**DX pitch:** "Your strategy is 40 lines and knows nothing about sequence numbers, heartbeats, or rate limits."

### 5.3 Hardware timestamping + Latency Blame Engine

Full per-order latency decomposition with hardware timestamps at both ends — proves your claims on the customer's hardware and exonerates you when the venue is slow.

### 5.4 Observability without hot-path cost

Per-core lock-free binary event rings, per-core HdrHistogram, USDT probes, sampled OTel, continuous pprof.

### 5.5 Local sandbox: `fingate dev`

```
$ fingate dev --venues coinbase-prime,okx,binance --scenario chaos
  ✓ Venue simulators generated from Venue Packs
  ✓ Chaos scenario loaded — 14 fault injectors armed
  ✓ Record/replay to .fgr files
```

### 5.6 Supply chain security

#![forbid(unsafe_code)] everywhere except 3 audited crates. SBOM, cosign, cargo-deny, cargo-vet, aws-lc-rs (FIPS), reproducible builds.

**Security selling point:** N:1 = credential consolidation. 100 pods with credentials → 0 pods with credentials + 1 HSM-backed process.

---

## PART 6 — THE MOAT: 15 HIGH-IMPACT FEATURES NOT YET MENTIONED

### 6.1 ⭐ Deterministic Time Machine — bit-exact replay of any trading day
### 6.2 ⭐ Venue Packs — the ecosystem play (community-maintained, signed, versioned)
### 6.3 ⭐ Session Shield — orders survive pod death (architecturally impossible for in-process libraries)
### 6.4 ⭐ Synthetic Cancel-on-Disconnect (per-pod, better than venue-native)
### 6.5 ClOrdID Namespace Vending (collision-free, venue-format-compliant)
### 6.6 ⭐ Ghost Mode — shadow deployment with byte-level diffing
### 6.7 Order State Ledger + Drop-Copy Fan-Out
### 6.8 Session Warm Pool (pre-established TCP, cuts recovery from ~2s to ~200ms)
### 6.9 WASM Plugin Sandbox (wasmtime AOT, fuel-metered, deterministic)
### 6.10 Latency Blame Engine (contractual latency SLO on FinGate-internal segment only)
### 6.11 Rate-Limit Simulator & Budget API
### 6.12 Formal Verification (TLA+ for HA protocol, Kani for ring buffer, Loom for atomics)
### 6.13 Conformance-as-a-Service & Compliance Evidence Pack Generator
### 6.14 Cross-Venue Atomic Mass-Cancel
### 6.15 Deterministic Multi-Tenant Fairness

---

## PART 7 — REFERENCE ARCHITECTURE

```
╔═══════════════════════════════════════════════════════════════════╗
║  STRATEGY PLANE (K8s, stateless, no credentials, no FIX)         ║
║  pod-01 (Rust) · pod-02 (Python) · pod-03 (C++) · ... × 100     ║
╠═══════════════════════════════════════════════════════════════════╣
║  FINGATE DATA PLANE (thread-per-core, shared-nothing, zero-alloc)║
║  SHARD 0–3 (isolated cores): ingress → classify → parse → risk  ║
║    → WASM hook → route → admit → fairness → sequence → WAL → TX ║
║  HOUSEKEEPING (core 0): fsync, Prometheus, UI, config, PTP       ║
║  OUT-OF-BAND CONTROL: 6-layer kill switch (separate process)     ║
╠═══════════════════════════════════════════════════════════════════╣
║  STANDBY (hot, fenced) │ VENUES (Coinbase · OKX · Binance · ...) ║
╚═══════════════════════════════════════════════════════════════════╝
```

**Crate layout:** fingate-core, fingate-fix, fingate-simd (⚠unsafe), fingate-ring (⚠unsafe), fingate-io (⚠unsafe), fingate-wal, fingate-risk (overflow-checks=true), fingate-ha (TLA+ spec), fingate-packs, fingate-wasm, fingate-telemetry, fingate-operator, fingate-sim, fingate-cli, sdk/{rust,c,cpp,python,java,go}

---

## PART 8 — PHASED ROADMAP & CLAIM DISCIPLINE

### Evidence Ladder

| Tier | Meaning | Language allowed |
|---|---|---|
| E0 | Design intent | "Planned for v0.5" — never in benchmark table |
| E1 | Microbenchmarked (criterion) | "In-memory, single-core, criterion, [exact spec]" |
| E2 | End-to-end on REF-PROD, open-loop, HdrHistogram | "Measured" — full claims allowed |
| E3 | Third-party reproduced | "Independently verified by [X]" |
| E4 | Contractual SLO | Put it in the MSA |

### Roadmap

| Phase | Duration | Deliverables |
|---|---|---|
| **P0** | 4 wks | Open-loop harness + latency knee curve; REF-DEV/REF-PROD split; Env abstraction; zero-alloc CI gate |
| **P1** | 12 wks | Thread-per-core; io_uring (3 backends); SIMD parser; SPSC shm; WAL; session SM; risk v1; 3 Venue Packs |
| **P2** | 10 wks | DST harness; HA + fencing + TLA+; hot upgrade; Session Shield; sandbox |
| **P3** | 8 wks | 6-layer kill switch; audit trail; evidence pack; PTP; Blame Engine |
| **P4** | 12 wks | Venue Pack registry (12+); Time Machine; Ghost Mode; K8s Operator; WASM; SDKs ×6 |
| **P5** | ongoing | Onload/ef_vi; AF_XDP market data; Order Ledger; PGO+BOLT; FPGA research |

---

## PART 9 — ANTI-GOALS

| Do NOT build | Why |
|---|---|
| Smart Order Routing | Customer alpha, regulated, different product |
| Userspace TCP stack | Correctness risk >> 3 µs gain. Use Onload. |
| Managed/hosted service (early) | Self-hosted is the differentiator |
| Matching engine / OMS / EMS | Different buyer, kills focus |
| Market data normalization (initially) | Enter via AF_XDP multicast plane later |
| Windows support | Zero ICP demand |
| Nanosecond claims without HW timestamps | What caused the last review failure |
| Any p50 marketing | You sell p99.9 |

---

## CLOSING — THREE THINGS THAT CARRY DISPROPORTIONATE WEIGHT

1. **Fix the measurement methodology first (§0.1).** Everything is built on numbers, and yours currently reproduce Little's Law.
2. **Build the deterministic Env abstraction before another line of data plane (§3.5, §6.1).** Unlocks simulation testing, time-machine replay, ghost mode, what-if analysis, and PGO data. Prohibitively expensive to retrofit.
3. **Lead with Session Shield, not latency (§6.3).** It makes your architecture _necessary_ rather than merely faster, and is impossible for in-process libraries to replicate.
