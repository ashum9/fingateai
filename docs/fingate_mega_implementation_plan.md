# FinGate Mega Implementation Plan
## Exhaustive Production-Level Engineering Blueprint
### "The Nginx of Finance" — From Zero to Enterprise Gateway

**Document Version:** 1.0  
**Date:** July 2026  
**Total Estimated LOC:** ~38,000 Rust + ~4,000 ancillary (TOML, TLA+, BPF, scripts, SDK bindings)  
**Total Timeline:** ~46 engineering weeks across 6 phases  
**Team Size Assumption:** 2–3 senior Rust engineers  

---

## TABLE OF CONTENTS

1. [Workspace Crate Architecture](#1-workspace-crate-architecture)
2. [Phase 0 — Measurement Discipline & Env Abstraction (Weeks 1–4)](#2-phase-0--measurement-discipline--env-abstraction-weeks-14)
3. [Phase 1 — Core Data Plane Engine (Weeks 5–16)](#3-phase-1--core-data-plane-engine-weeks-516)
4. [Phase 2 — Session Correctness & High Availability (Weeks 17–26)](#4-phase-2--session-correctness--high-availability-weeks-1726)
5. [Phase 3 — Risk, Kill Switch & Compliance (Weeks 27–34)](#5-phase-3--risk-kill-switch--compliance-weeks-2734)
6. [Phase 4 — Ecosystem & Developer Experience (Weeks 35–46)](#6-phase-4--ecosystem--developer-experience-weeks-3546)
7. [Phase 5 — Performance Frontier & Research (Ongoing)](#7-phase-5--performance-frontier--research-ongoing)
8. [Cross-Cutting Concerns](#8-cross-cutting-concerns)
9. [Evidence Ladder & Claim Discipline](#9-evidence-ladder--claim-discipline)
10. [Anti-Goals](#10-anti-goals)
11. [Risk Register](#11-risk-register)

---

## 1. WORKSPACE CRATE ARCHITECTURE

### 1.1 Cargo Workspace Layout

```
fingate/
├── Cargo.toml                          # [workspace] root
├── crates/
│   ├── fingate-core/                   # Thread-per-core runtime, shard orchestrator
│   ├── fingate-fix/                    # FIX 4.2/4.4/5.0 codec, session state machine
│   ├── fingate-simd/                   # ⚠ unsafe — AVX2/AVX-512/NEON SIMD parser
│   ├── fingate-ring/                   # ⚠ unsafe — SPSC shared-memory ring buffer
│   ├── fingate-io/                     # ⚠ unsafe — io_uring / epoll / kqueue backends
│   ├── fingate-wal/                    # Write-Ahead Log with BLAKE3 hash chains
│   ├── fingate-risk/                   # Pre-trade risk engine (overflow-checks = true)
│   ├── fingate-route/                  # HRW hash, P2C+EWMA, GCRA, DRR fairness
│   ├── fingate-ha/                     # Active-passive HA, fencing, hot upgrade
│   ├── fingate-packs/                  # Venue Pack loader, validator, registry client
│   ├── fingate-wasm/                   # WASM plugin sandbox (wasmtime AOT)
│   ├── fingate-telemetry/              # Per-core HdrHistogram, USDT, Prometheus
│   ├── fingate-sim/                    # Deterministic simulation testing (DST) harness
│   ├── fingate-killswitch/             # 6-layer kill switch (eBPF loader + userspace)
│   ├── fingate-audit/                  # Audit trail, Ed25519 signing, compliance pack
│   └── fingate-env/                    # Env trait: RealEnv, SimEnv (clock, RNG, platform)
├── bins/
│   ├── fingate/                        # Main gateway binary
│   ├── fingate-cli/                    # CLI: tune, dev, killswitch, replay, bench
│   └── fingate-operator/               # Kubernetes operator (kube-rs)
├── sdk/
│   ├── rust/                           # Native Rust client SDK
│   ├── c/                              # C FFI bindings (cbindgen)
│   ├── cpp/                            # C++ header-only wrapper
│   ├── python/                         # PyO3 bindings
│   ├── java/                           # JNI bindings
│   └── go/                             # CGo bindings
├── bpf/                                # eBPF/XDP programs (libbpf-rs)
├── tla/                                # TLA+ formal specifications
├── packs/                              # Built-in Venue Pack definitions (TOML)
│   ├── coinbase-prime.toml
│   ├── okx-v5.toml
│   └── binance-spot.toml
├── docs/                               # All specification documents
├── tests/                              # Integration & E2E tests
├── benches/                            # Criterion benchmarks
└── scripts/                            # Automation, CI, benchmark runners
```

### 1.2 Crate Dependency Graph

```
fingate-env ◄──────────────────────────────────────────────────────┐
    ▲                                                               │
    │                                                               │
fingate-simd ◄── fingate-fix ◄── fingate-route ◄── fingate-core    │
                     ▲                ▲                  ▲          │
                     │                │                  │          │
                fingate-wal      fingate-risk        fingate-io     │
                     ▲                ▲                  ▲          │
                     │                │                  │          │
                fingate-ha       fingate-killswitch  fingate-ring   │
                     ▲                                   ▲          │
                     │                                   │          │
                fingate-sim ◄── fingate-telemetry ◄──────┘          │
                     ▲                                              │
                     │                                              │
                fingate-packs ◄── fingate-wasm ◄── fingate-audit ◄──┘
```

### 1.3 Unsafe Budget

| Crate | `unsafe` Scope | Justification | Audit Strategy |
|:---|:---|:---|:---|
| `fingate-simd` | SIMD intrinsics (`_mm256_*`, `_mm512_*`, NEON) | Platform-specific vectorized parsing | Kani proofs, Miri, fuzz corpus |
| `fingate-ring` | `AtomicU64` raw pointer arithmetic, `mmap` | Vyukov SPSC ring, shared memory | Loom model checking, Miri, `proptest` |
| `fingate-io` | `io_uring` SQE/CQE submission, registered buffers | Zero-copy I/O submission | Integration test suite, ASAN |
| All others | `#![forbid(unsafe_code)]` | Everything else is safe Rust | `cargo-deny`, `cargo-vet` |

---

## 2. PHASE 0 — MEASUREMENT DISCIPLINE & ENV ABSTRACTION (WEEKS 1–4)

> **STATUS: ✅ COMPLETE** — 33/33 tests passing, latency knee curve validated at 50k req/s on REF-DEV.

### 2.1 Deliverables Completed

| Deliverable | File | LOC | Status |
|:---|:---|:---:|:---:|
| `Env` trait (`RealEnv`, `SimEnv`) | `src/env.rs` | ~120 | ✅ |
| Open-loop benchmark harness | `src/bin/openloop_loadtest.rs` | ~350 | ✅ |
| CO-corrected HdrHistogram | Integrated in harness | — | ✅ |
| Latency knee curve sweep (`--sweep`) | Integrated in harness | — | ✅ |
| Service Demand formula ($D = L / \lambda$) | Integrated in harness | — | ✅ |
| Benchmark automation script | `scripts/run_phase0_benchmarks.sh` | ~80 | ✅ |
| SimEnv unit tests | `tests/env_test.rs` | ~60 | ✅ |

### 2.2 Key Formulas Validated

**Service Demand (honest metric):**
$$D = \frac{L}{\lambda} = \frac{\text{concurrency}}{\text{throughput}}$$

**Coordinated Omission Correction:**
$$T_{\text{corrected}} = T_{\text{recv}} - T_{\text{scheduled}}$$
$$T_{\text{raw}} = T_{\text{recv}} - T_{\text{actual\_sent}}$$

**Latency Knee Detection:** CO p99.9 spike from 1.93ms → 55.55ms at 50k req/s on REF-DEV confirms saturation boundary.

---

## 3. PHASE 1 — CORE DATA PLANE ENGINE (WEEKS 5–16)

### 3.1 Sprint Breakdown

| Week | Sprint | Deliverables |
|:---:|:---|:---|
| 5–6 | **S1.1: fingate-fix** | FIX codec: field scanner, tag extractor, message builder, checksum |
| 7–8 | **S1.2: fingate-simd** | SIMD SOH scanner (AVX2/NEON), SWAR tag parser, perfect hash table |
| 9–10 | **S1.3: fingate-ring** | SPSC shared-memory ring buffer (Vyukov layout), wait strategies |
| 11–12 | **S1.4: fingate-io** | io_uring / epoll / kqueue backend abstraction, SQPOLL mode |
| 13–14 | **S1.5: fingate-core** | Thread-per-core shard orchestrator, session ownership, core pinning |
| 15–16 | **S1.6: fingate-wal + fingate-packs** | WAL with BLAKE3 chains, 3 initial Venue Packs |

---

### 3.2 Crate: `fingate-fix` (~2,500 LOC)

**Purpose:** FIX 4.2/4.4/5.0 message codec — zero-allocation field scanning, message construction, and checksum validation.

#### Core Structs

```rust
/// Zero-copy view over a raw FIX message buffer.
/// No heap allocation — all offsets point into the original &[u8].
pub struct FixMessage<'a> {
    raw: &'a [u8],
    field_index: ArrayVec<FieldEntry, 64>,  // max 64 fields per message
    msg_type: MsgType,                       // parsed Tag 35
    checksum_valid: bool,
}

/// A single field's position within the raw buffer.
#[derive(Copy, Clone)]
pub struct FieldEntry {
    tag: u16,          // FIX tag number (max 9999)
    value_offset: u16, // byte offset into raw buffer
    value_len: u16,    // byte length of value
}

/// Strongly-typed MsgType enum for hot-path branching.
#[repr(u8)]
pub enum MsgType {
    Logon          = 0x41,  // 'A'
    Logout         = 0x35,  // '5'
    Heartbeat      = 0x30,  // '0'
    TestRequest    = 0x31,  // '1'
    ResendRequest  = 0x32,  // '2'
    Reject         = 0x33,  // '3'
    NewOrderSingle = 0x44,  // 'D'
    OrderCancel    = 0x46,  // 'F'
    OrderReplace   = 0x47,  // 'G'
    ExecutionReport = 0x38, // '8'
    MassCancel     = 0x71,  // 'q'
    Unknown(u8),
}

/// Zero-alloc FIX message builder for outbound messages.
pub struct FixBuilder {
    buf: [u8; 4096],     // stack-allocated output buffer
    len: usize,
    seq_num: u64,
    body_len_offset: usize,  // patch point for Tag 9
}
```

#### File Manifest

| File | Responsibility | Est. LOC |
|:---|:---|:---:|
| `lib.rs` | Module exports, `FixMessage`, `MsgType` | ~150 |
| `scanner.rs` | SOH-delimited field scanning (scalar fallback) | ~300 |
| `builder.rs` | `FixBuilder` zero-alloc outbound message construction | ~400 |
| `checksum.rs` | Modulo-256 checksum compute + validate | ~80 |
| `session_msg.rs` | Logon/Logout/Heartbeat/TestRequest/ResendRequest builders | ~350 |
| `tags.rs` | Tag constants, perfect hash table, `TagSet` bitfield | ~200 |
| `codec.rs` | Encode/decode pipeline (scan → index → extract) | ~250 |
| `error.rs` | `FixError` enum, reject reason codes | ~80 |
| `tests/` | Unit tests: round-trip, malformed messages, edge cases | ~700 |

---

### 3.3 Crate: `fingate-simd` (~1,800 LOC)

**Purpose:** Platform-specific SIMD acceleration for FIX parsing. Ships three compile-time paths: AVX-512, AVX2, ARM NEON.

#### SIMD SOH Scanner Algorithm

```
Pass 1 — Vectorized SOH (0x01) Delimiter Scan:
  AVX-512: Load 64 bytes → _mm512_cmpeq_epi8_mask(chunk, SOH_VEC) → bitmask
  AVX-2:   Load 32 bytes → _mm256_cmpeq_epi8 → _mm256_movemask_epi8 → bitmask
  NEON:    Load 16 bytes → vceqq_u8 → horizontal reduce → bitmask
  
  For each set bit: field_offsets[n++] = base + trailing_zeros(mask)
  
  Performance (REF-PROD, 400B message, hot L1):
    AVX-512: ~12–20 ns (7 iterations × 64B)
    AVX-2:   ~20–35 ns (13 iterations × 32B)
    NEON:    ~30–50 ns (25 iterations × 16B)
```

#### SWAR Tag Number Parser

```
Pass 2 — SWAR (SIMD Within A Register) Tag Parsing:
  Tags are 1–5 ASCII digits followed by '=' (0x3D).
  
  Load 8 bytes into u64 → mask ASCII range → subtract 0x30 →
  multiply-accumulate via SWAR parallel widening:
    tag = ((b0 * 10 + b1) * 10 + b2) ...
  
  ~4 instructions for up to 5-digit tags.
  Performance: ~2–4 ns per tag extraction.
```

#### Compile-Time Perfect Hash for Tag Interning

```
Pass 3 — Tag Interning:
  4 KB lookup table (u16 tag → u8 slot index).
  Only 25–30 tags are "hot" (35, 49, 56, 11, 38, 44, 54, 55, etc.).
  Table fits permanently in L1 data cache.
  
  Lookup: ~1–2 ns per tag.
```

#### Runtime SIMD Dispatch

```rust
/// Detected at startup via a 1ms microbenchmark.
/// Picks AVX-512 only if it does NOT cause frequency throttling.
pub enum SimdLevel {
    Scalar,        // Fallback for all platforms
    Neon,          // ARM (Apple M-series, AWS Graviton)
    Avx2,          // x86_64 baseline (Sandy Bridge+)
    Avx512,        // x86_64 (Skylake-SP+, Ice Lake+) — if no downclocking
}

pub fn detect_simd_level() -> SimdLevel {
    // Run 10,000 iterations of SOH scan with AVX-512
    // Compare wall-clock against AVX2 run
    // If AVX-512 is >10% slower → frequency throttling → pick AVX2
}
```

#### File Manifest

| File | Responsibility | Est. LOC |
|:---|:---|:---:|
| `lib.rs` | `SimdLevel` detection, dispatch table | ~120 |
| `soh_avx2.rs` | AVX2 SOH delimiter scan | ~200 |
| `soh_avx512.rs` | AVX-512 SOH delimiter scan | ~200 |
| `soh_neon.rs` | ARM NEON SOH delimiter scan | ~200 |
| `soh_scalar.rs` | Portable scalar fallback | ~100 |
| `swar.rs` | SWAR tag number parser | ~150 |
| `perfect_hash.rs` | Compile-time perfect hash table generation | ~200 |
| `checksum_simd.rs` | `_mm256_sad_epu8` vectorized checksum | ~120 |
| `dispatch.rs` | Runtime dispatch + throttle detection benchmark | ~150 |
| `tests/` | Fuzz targets, cross-platform correctness, Kani proofs | ~400 |

---

### 3.4 Crate: `fingate-ring` (~1,500 LOC)

**Purpose:** Lock-free SPSC shared-memory ring buffer for pod-to-gateway IPC.

#### Memory Layout (Exact Byte Map)

```
Total ring size: 2 MiB (backed by MAP_HUGETLB 2M page)

OFFSET      SIZE        CONTENT
────────────────────────────────────────────────────────────────
0x0000      4096 B      CONTROL BLOCK
  +0x00       8 B         magic: u64 = 0x46494E47_41544500 ("FINGATE\0")
  +0x08       4 B         abi_version: u32 = 1
  +0x0C       4 B         ring_capacity: u32 (power of 2, e.g., 4096)
  +0x10       4 B         slot_size: u32 = 512
  +0x14       4 B         producer_pid: u32
  +0x18       4 B         consumer_pid: u32
  +0x1C       8 B         epoch: u64 (monotonic, incremented on reconnect)
  +0x24       4 B         flags: u32 (ACTIVE | DRAINING | DEAD)
  +0x28    4056 B         reserved / padding to page boundary

0x1000        64 B      PRODUCER CACHE LINE (isolated — no false sharing)
  +0x00       8 B         head: AtomicU64 (Relaxed store by producer, Acquire load by consumer)
  +0x08      56 B         padding to 64B cache line

0x1040        64 B      CONSUMER CACHE LINE (isolated — no false sharing)
  +0x00       8 B         tail: AtomicU64 (Relaxed store by consumer, Acquire load by producer)
  +0x08      56 B         padding to 64B cache line

0x1080    capacity × 512 B   SLOT ARRAY (Vyukov per-slot sequence pattern)
  Per slot (512 B):
  +0x00       8 B         seq: AtomicU64 (sequence number for Vyukov publish/consume)
  +0x08       4 B         msg_len: u32
  +0x0C       4 B         msg_type: u32
  +0x10       8 B         timestamp_ns: u64 (from Env::now_nanos)
  +0x18     472 B         payload: [u8; 472] (inline message body)
  +0x1F0     16 B         overflow_ptr: Option<u64> (offset into overflow arena, for msgs > 472B)

0x1080 + capacity×512    OVERFLOW ARENA (remaining space in 2 MiB region)
  Bump allocator for rare messages exceeding 472 bytes.
  Reset on ring wrap-around.
```

#### Vyukov SPSC Publish/Consume Protocol

```rust
/// Producer: publish a message to the ring.
pub fn try_push(&self, msg: &[u8]) -> Result<(), RingFull> {
    let head = self.head.load(Ordering::Relaxed);
    let slot = &self.slots[head & self.mask];
    let seq = slot.seq.load(Ordering::Acquire);
    
    if seq != head {
        return Err(RingFull);  // Consumer hasn't consumed this slot yet
    }
    
    // Write payload (no atomic needed — we own this slot)
    slot.write_payload(msg);
    
    // Release-publish: make payload visible before advancing sequence
    slot.seq.store(head + 1, Ordering::Release);
    self.head.store(head + 1, Ordering::Relaxed);
    Ok(())
}

/// Consumer: consume a message from the ring.
pub fn try_pop(&self) -> Option<&[u8]> {
    let tail = self.tail.load(Ordering::Relaxed);
    let slot = &self.slots[tail & self.mask];
    let seq = slot.seq.load(Ordering::Acquire);
    
    if seq != tail + 1 {
        return None;  // Producer hasn't published to this slot yet
    }
    
    let payload = slot.read_payload();
    
    // Release-consume: mark slot as available for producer
    slot.seq.store(tail + self.capacity, Ordering::Release);
    self.tail.store(tail + 1, Ordering::Relaxed);
    Some(payload)
}
```

#### Wait Strategies

```rust
pub enum WaitStrategy {
    /// Sub-100ns wake latency. Burns CPU core at 100%.
    /// Use for: ultra-low-latency hot pods (market makers).
    BusySpin,
    
    /// ~500ns–1µs wake latency. Yields CPU slice periodically.
    /// Use for: default production pods.
    SpinThenYield { spin_iterations: u32 },  // default: 1000
    
    /// ~5–15µs wake latency. Parks on futex after spinning.
    /// Use for: cold/infrequent pods, batch systems.
    SpinThenPark { spin_iterations: u32 },   // default: 500
}
```

#### Expected Latency

| Transport | p50 | p99.9 | Wait Strategy |
|:---|:---:|:---:|:---|
| SPSC Ring (BusySpin) | ~120–250 ns | ~400 ns | BusySpin |
| SPSC Ring (SpinYield) | ~250–400 ns | ~800 ns | SpinThenYield |
| SPSC Ring (SpinPark) | ~5–15 µs | ~25 µs | SpinThenPark |

#### File Manifest

| File | Responsibility | Est. LOC |
|:---|:---|:---:|
| `lib.rs` | Ring creation, `shm_open`/`memfd_create`, `mmap` | ~250 |
| `ring.rs` | Vyukov SPSC push/pop, overflow arena | ~350 |
| `control.rs` | Control block layout, ABI versioning, magic validation | ~120 |
| `wait.rs` | `WaitStrategy` enum, adaptive spin-yield-park | ~150 |
| `death.rs` | `pidfd` peer-death detection, epoch fencing | ~120 |
| `scm_rights.rs` | fd passing via `SCM_RIGHTS` over control UDS | ~100 |
| `tests/` | Loom model checking, proptest, Miri, fuzz targets | ~400 |

---

### 3.5 Crate: `fingate-io` (~2,000 LOC)

**Purpose:** Async I/O backend abstraction. Three backends: `io_uring` (full), `io_uring` (basic), `epoll`/`kqueue`.

#### io_uring Configuration (REF-PROD)

```rust
pub struct IoUringConfig {
    pub ring_size: u32,           // 4096 SQEs
    pub sqpoll_idle_ms: u32,      // 2000ms before SQPOLL thread sleeps
    pub sqpoll_cpu: u32,          // Pin SQPOLL thread to shard_cpu + 8
    pub registered_files: u32,    // 256 pre-registered file descriptors
    pub registered_buffers: u32,  // 128 pre-registered I/O buffers
    pub recv_multishot: bool,     // true on kernel 6.0+
    pub napi_busy_poll_us: u32,   // 100µs busy-poll timeout
}
```

| io_uring Feature | Kernel Requirement | Latency Saved |
|:---|:---|:---|
| SQPOLL (zero syscall steady state) | 5.1+ | ~400–700 ns/op |
| FIXED_FILE + register_files | 5.1+ | ~50–80 ns/op |
| register_buffers | 5.1+ | ~100–200 ns/op |
| RECV_MULTISHOT + buf_ring | 5.19/6.0+ | Eliminates SQ pressure |
| DEFER_TASKRUN + SINGLE_ISSUER | 6.0/6.1+ | p99.9 improvement |
| register_napi busy poll | 6.9+ | ~3–8 µs off RX path |

#### File Manifest

| File | Responsibility | Est. LOC |
|:---|:---|:---:|
| `lib.rs` | `IoBackend` trait, runtime detection | ~150 |
| `uring_full.rs` | Full io_uring (SQPOLL, multishot, NAPI) | ~500 |
| `uring_basic.rs` | Basic io_uring (no SQPOLL, kernel 5.10+) | ~300 |
| `epoll.rs` | epoll backend (Linux fallback) | ~250 |
| `kqueue.rs` | kqueue backend (macOS REF-DEV) | ~250 |
| `buffer_pool.rs` | Pre-registered buffer ring management | ~200 |
| `tests/` | Cross-backend integration tests | ~350 |

---

### 3.6 Crate: `fingate-core` (~3,500 LOC)

**Purpose:** Thread-per-core shard orchestrator. Owns the main event loop, session affinity, and inter-shard SPSC routing.

#### Shard Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│  CORE 0 (Housekeeping — NOT isolated, standard scheduler)            │
│  • WAL fsync worker                                                  │
│  • Prometheus /metrics HTTP endpoint                                 │
│  • WebSocket live dashboard                                          │
│  • Config reload (SIGHUP handler)                                    │
│  • PTP clock discipline (phase 5)                                    │
│  • Kill switch control plane listener                                │
└──────────────────────────────────────────────────────────────────────┘
┌─────────────┐┌─────────────┐┌─────────────┐┌─────────────┐
│  CORE 4     ││  CORE 5     ││  CORE 6     ││  CORE 7     │
│  SHARD 0    ││  SHARD 1    ││  SHARD 2    ││  SHARD 3    │
│             ││             ││             ││             │
│ isolcpus    ││ isolcpus    ││ isolcpus    ││ isolcpus    │
│ nohz_full   ││ nohz_full   ││ nohz_full   ││ nohz_full   │
│ SCHED_FIFO  ││ SCHED_FIFO  ││ SCHED_FIFO  ││ SCHED_FIFO  │
│ mlockall    ││ mlockall    ││ mlockall    ││ mlockall    │
│             ││             ││             ││             │
│ Owns:       ││ Owns:       ││ Owns:       ││ Owns:       │
│  Sessions   ││  Sessions   ││  Sessions   ││  Sessions   │
│  {A,B}      ││  {C}        ││  {D,E}      ││  {F}        │
│  Accounts   ││  Accounts   ││  Accounts   ││  Accounts   │
│  hash%4==0  ││  hash%4==1  ││  hash%4==2  ││  hash%4==3  │
│  Risk state ││  Risk state ││  Risk state ││  Risk state │
│  (plain u64)││  (plain u64)││  (plain u64)││  (plain u64)│
│             ││             ││             ││             │
│ NO LOCKS    ││ NO LOCKS    ││ NO LOCKS    ││ NO LOCKS    │
│ NO ATOMICS  ││ NO ATOMICS  ││ NO ATOMICS  ││ NO ATOMICS  │
│ ON HOT PATH ││ ON HOT PATH ││ ON HOT PATH ││ ON HOT PATH │
└─────────────┘└─────────────┘└─────────────┘└─────────────┘
```

#### Shard State (per-core, non-atomic)

```rust
/// Entire state owned by one core. No Arc, no Mutex, no Atomic.
pub struct ShardState {
    pub shard_id: u8,
    pub cpu_id: u32,
    
    // Session ownership table (dense array, VenueSessionId → Session)
    pub sessions: Vec<FixSession>,      // pre-allocated, never grows after warmup
    
    // Account ownership table (AccountId → AccountRiskState)
    pub accounts: Vec<AccountRiskState>, // pre-allocated, never grows after warmup
    
    // Per-shard WAL writer (mmap segment)
    pub wal: WalWriter,
    
    // Per-shard metrics (plain u64 counters, no atomics)
    pub metrics: ShardMetrics,
    
    // Inbound SPSC rings from pods (one per connected pod)
    pub pod_rings: Vec<RingConsumer>,
    
    // Outbound SPSC rings to pods (one per connected pod)
    pub pod_tx_rings: Vec<RingProducer>,
    
    // Venue TCP connections (managed by io backend)
    pub venue_connections: Vec<VenueConnection>,
}
```

#### Core Event Loop (per-shard, ~600 lines)

```rust
/// The shard event loop. Runs on an isolated core. Never yields to OS scheduler.
pub fn shard_event_loop(shard: &mut ShardState, io: &mut IoBackend, env: &dyn Env) {
    loop {
        // 1. Poll inbound SPSC rings from all connected pods
        for ring in &shard.pod_rings {
            while let Some(msg) = ring.try_pop() {
                process_pod_message(shard, msg, env);
            }
        }
        
        // 2. Poll io_uring/epoll completions for venue TCP data
        io.poll_completions(|event| {
            process_venue_event(shard, event, env);
        });
        
        // 3. Check heartbeat timers (per-session)
        check_heartbeat_timers(shard, env);
        
        // 4. Drain inter-shard SPSC ring (cross-shard messages)
        while let Some(cmd) = shard.control_ring.try_pop() {
            process_control_command(shard, cmd);
        }
    }
}
```

#### File Manifest

| File | Responsibility | Est. LOC |
|:---|:---|:---:|
| `lib.rs` | Crate root, `ShardState`, public API | ~200 |
| `shard.rs` | Shard event loop, message dispatch | ~600 |
| `orchestrator.rs` | Thread spawner, core pinning, `mlockall` | ~350 |
| `session.rs` | FIX session ownership, heartbeat timer | ~400 |
| `pod_manager.rs` | Pod connection accept, ring allocation | ~300 |
| `venue_manager.rs` | Venue TCP connection lifecycle | ~300 |
| `config.rs` | Shard topology config from TOML | ~200 |
| `warmup.rs` | Pre-allocation, pre-fault, zero-alloc gate | ~150 |
| `shutdown.rs` | Graceful drain, fd handoff for hot upgrade | ~200 |
| `tests/` | Shard integration tests with SimEnv | ~800 |

---

### 3.7 Crate: `fingate-wal` (~1,500 LOC)

**Purpose:** Append-only Write-Ahead Log with BLAKE3 hash chains for tamper-evident audit trails.

#### WAL Segment Layout

```
SEGMENT FILE: wal-{segment_id:08x}.wal (pre-allocated via fallocate, 64 MiB)

OFFSET      SIZE        CONTENT
────────────────────────────────────────────────────────────────
0x0000      4096 B      SEGMENT HEADER
  +0x00       8 B         magic: u64 = 0x46475741_4C000001 ("FGWAL\0\0\1")
  +0x08       8 B         segment_id: u64
  +0x10       8 B         first_msg_seq: u64
  +0x18      32 B         prev_segment_hash: [u8; 32] (BLAKE3)
  +0x38       8 B         created_at_ns: u64
  +0x40    4024 B         reserved / padding

0x1000      N × 64-aligned  RECORD ARRAY
  Per record (64-byte aligned):
  +0x00       4 B         record_len: u32 (total record including header)
  +0x04       4 B         crc32c: u32 (hardware CRC32C of payload)
  +0x08       1 B         rec_type: u8 (0x01=MSG, 0x02=CHECKPOINT, 0x03=EPOCH)
  +0x09       3 B         reserved
  +0x0C       8 B         msg_seq_num: u64
  +0x14       8 B         hw_timestamp_ns: u64
  +0x1C      32 B         chain_hash: [u8; 32] (BLAKE3(prev_hash || this_record))
  +0x3C       4 B         payload_len: u32
  +0x40       N B         payload: [u8; payload_len]
  padding to 64-byte alignment
```

#### Group Commit Modes

```rust
pub enum CommitMode {
    /// fsync after every message. +20–80µs. For regulated equities.
    SyncPerMessage,
    
    /// Buffer writes, fsync every `interval`. Default: 50µs.
    /// Added latency: 0–interval. Throughput: ~200k+ msg/s.
    GroupCommit { interval: Duration },
    
    /// Replicate to standby via SPSC ring, then send to venue.
    /// Added latency: +5–15µs. Requires HA pair.
    ReplicateThenSend,
    
    /// No fsync. Maximum throughput. For crypto with ResetSeqNum=Y.
    Async,
}
```

#### Recovery Algorithm

```
1. Open latest segment file.
2. Seek to last CHECKPOINT record (or segment start).
3. Sequential scan forward:
   a. Read record_len.
   b. Validate CRC32C (hardware instruction, ~120ns for 400B).
   c. Validate BLAKE3 chain_hash against running hash state.
   d. If valid: advance cursor, update running hash.
   e. If invalid: TRUNCATE file at this offset. Recovery complete.
4. Typical recovery time: <100ms for 64 MiB segment.
```

#### File Manifest

| File | Responsibility | Est. LOC |
|:---|:---|:---:|
| `lib.rs` | Public API, `WalWriter`, `WalReader` | ~200 |
| `segment.rs` | Segment creation, `fallocate`, header I/O | ~250 |
| `writer.rs` | Append record, CRC32C, BLAKE3 chain, group commit | ~350 |
| `reader.rs` | Sequential scan, recovery, truncation | ~250 |
| `checksum.rs` | Hardware CRC32C wrapper (SSE4.2 / ARM CRC) | ~80 |
| `tests/` | Torn-write simulation, recovery correctness, fuzz | ~400 |

---

### 3.8 Crate: `fingate-packs` (~800 LOC)

**Purpose:** Venue Pack loader, validator, and registry client.

#### Venue Pack TOML Schema

```toml
[venue]
name = "coinbase-prime"
version = "1.2.0"
protocol = "FIX-4.2"
maintainer = "prismlabs"
signature = "ed25519:..." # signed by maintainer key

[connection]
host = "fix.prime.coinbase.com"
port = 4198
ssl = true
heartbeat_interval_s = 30
cancel_on_disconnect = true
reset_seq_on_logon = false

[rate_limits]
orders_per_second = 30
cancels_per_second = 100
messages_per_second = 150
burst_window_ms = 100

[rate_limits.gcra]
emission_interval_ns = 33_333_333  # 1/30 sec
burst_capacity = 5

[dialect]
# Tag overrides, custom fields, venue-specific behaviors
exec_report_has_tag_150 = true
uses_tag_20000_for_venue_order_id = false
max_clordid_length = 20
clordid_charset = "alphanumeric"

[tags.custom]
20001 = { name = "VenueInternalId", type = "STRING" }
```

---

### 3.9 Phase 1 LOC Summary

| Crate | Estimated LOC |
|:---|:---:|
| `fingate-fix` | ~2,500 |
| `fingate-simd` | ~1,800 |
| `fingate-ring` | ~1,500 |
| `fingate-io` | ~2,000 |
| `fingate-core` | ~3,500 |
| `fingate-wal` | ~1,500 |
| `fingate-packs` | ~800 |
| **Phase 1 Total** | **~13,600** |

---

## 4. PHASE 2 — SESSION CORRECTNESS & HIGH AVAILABILITY (WEEKS 17–26)

### 4.1 Sprint Breakdown

| Week | Sprint | Deliverables |
|:---:|:---|:---|
| 17–18 | **S2.1: FIX Session State Machine** | Complete FIX SM: Logon, Heartbeat, ResendRequest, GapFill, Logout |
| 19–20 | **S2.2: Session Shield** | Pod-death detection, order orphan protection, reconcile() API |
| 21–22 | **S2.3: fingate-sim (DST)** | Deterministic Simulation Testing harness with fault injection |
| 23–24 | **S2.4: fingate-ha** | Active-passive HA, fencing tokens, standby replication |
| 25–26 | **S2.5: Hot Binary Upgrade** | SCM_RIGHTS fd transfer, zero-downtime binary swap |

### 4.2 FIX Session State Machine (Added to `fingate-fix`)

```
                    ┌──────────┐
            ┌──────►│CONNECTED │◄──────┐
            │       └────┬─────┘       │
            │            │ Send Logon  │
            │            ▼             │
            │       ┌──────────┐       │
            │       │LOGON_SENT│       │
            │       └────┬─────┘       │
            │            │ Recv Logon  │ Timeout/Reject
            │            ▼             │
            │       ┌──────────┐       │
    Logout  │       │ ACTIVE   │───────┘
    ◄───────┤       └──┬───┬───┘
            │          │   │
            │   Recv   │   │ Recv
            │   ResendReq  │ SeqNum Gap
            │          │   │
            │          ▼   ▼
            │       ┌──────────┐
            │       │RESENDING │
            │       └────┬─────┘
            │            │ Resend complete
            │            ▼
            │       ┌──────────┐
            └───────│ ACTIVE   │
                    └──────────┘
```

#### Session Invariants (Checked by DST After Every Event)

```
INVARIANT 1: No outbound MsgSeqNum is ever reused or skipped.
INVARIANT 2: No acknowledged order is ever lost.
INVARIANT 3: No order is sent twice without PossDupFlag=Y.
INVARIANT 4: No risk limit is ever exceeded (even during resend).
INVARIANT 5: SendingTime is always within 2 seconds of wall clock.
INVARIANT 6: Heartbeat/TestRequest are serviced within HeartBtInt + grace.
```

### 4.3 Crate: `fingate-sim` (~2,500 LOC) — Deterministic Simulation Testing

```rust
/// The DST harness virtualizes EVERYTHING:
pub trait SimNetwork {
    fn send(&mut self, from: NodeId, to: NodeId, msg: &[u8]);
    fn deliver_next(&mut self) -> Option<(NodeId, NodeId, Vec<u8>)>;
    fn inject_fault(&mut self, fault: NetworkFault);
}

pub enum NetworkFault {
    Partition { between: (NodeId, NodeId), duration: Duration },
    Reorder { probability: f64 },
    Duplicate { probability: f64 },
    Delay { min: Duration, max: Duration },
    RstMidMessage { after_bytes: usize },
}

pub enum VenueFault {
    SeqNumGap { skip: u64 },
    UnsolicitedResendRequest { from_seq: u64, to_seq: u64 },
    OutOfOrderExecReport,
    RejectLogon { reason: &'static str },
}

pub enum DiskFault {
    FsyncFails { errno: i32 },
    TornWrite { at_byte: usize },
    Enospc,
}

pub enum ProcessFault {
    SigkillAtInstruction { instruction_n: u64 },
    DoubleStart,  // split-brain simulation
    ClockJump { delta: Duration },
}
```

**Marketing claim target:** _"FinGate has executed 4.2 billion simulated trading hours across 11 million injected fault scenarios, with every failure reproducible from a seed."_

### 4.4 Crate: `fingate-ha` (~2,000 LOC) — High Availability

#### Split-Brain Prevention (5 Layers)

| Layer | Mechanism | Implementation |
|:---:|:---|:---|
| 1 | Monotonic fencing token from lease store | etcd/consul lease with monotonic revision |
| 2 | Lease expiry > detection time | Lease TTL = 10s, health check = 2s |
| 3 | Venue rejects duplicate logon | FIX Logon with same SenderCompID |
| 4 | STONITH (Shoot The Other Node In The Head) | IPMI power-off / PDU API call |
| 5 | eBPF egress fence | `tc-egress` BPF drop on standby NIC |

#### Hot Binary Upgrade Protocol

```
Step 1: New binary starts, connects to control UDS.
Step 2: Old binary serializes: session state, sequence numbers, risk state.
Step 3: Old binary sends via SCM_RIGHTS:
        - Listening socket fds
        - Venue TCP socket fds
        - WAL mmap fd
        - SPSC ring fds (all pod connections)
Step 4: New binary inherits all fds, attaches to same mmap regions.
Step 5: New binary sends ACK. Old binary exits.
Step 6: Total handover time: <5ms. Zero TCP connections dropped.
```

### 4.5 Phase 2 LOC Summary

| Crate / Module | Estimated LOC |
|:---|:---:|
| FIX Session SM (added to `fingate-fix`) | ~1,500 |
| Session Shield (added to `fingate-core`) | ~800 |
| `fingate-sim` | ~2,500 |
| `fingate-ha` | ~2,000 |
| Hot Upgrade (added to `fingate-core`) | ~600 |
| **Phase 2 Total** | **~7,400** |

---

## 5. PHASE 3 — RISK, KILL SWITCH & COMPLIANCE (WEEKS 27–34)

### 5.1 Sprint Breakdown

| Week | Sprint | Deliverables |
|:---:|:---|:---|
| 27–28 | **S3.1: fingate-risk** | Pre-trade risk engine, 11 branchless checks, fixed-point arithmetic |
| 29–30 | **S3.2: fingate-route** | HRW hashing, P2C+EWMA, Hierarchical GCRA, DRR fairness |
| 31–32 | **S3.3: fingate-killswitch** | 6-layer kill switch with eBPF tc-egress programs |
| 33–34 | **S3.4: fingate-audit** | BLAKE3 hash chain, Ed25519 signing, compliance evidence pack |

### 5.2 Crate: `fingate-risk` (~1,800 LOC)

#### AccountRiskState (Cache-Line Aligned, Fixed-Point Only)

```rust
/// One cache line (64 bytes). Owned by exactly one shard core.
/// All arithmetic is i64 scaled integers. NEVER f32/f64.
/// overflow-checks = true in Cargo.toml for this crate.
#[repr(C, align(64))]
pub struct AccountRiskState {
    pub net_position: i64,        // scaled by 10^8 (satoshi-level precision)
    pub gross_notional: i64,      // scaled by 10^6
    pub open_order_count: u32,
    pub working_qty: u32,
    pub gcra_orders: Gcra,        // 24 bytes inline
    pub flags: u32,               // bitfield: KILLED | RESTRICTED | LIQUIDATE_ONLY
    pub limit_set_idx: u32,       // index into pre-loaded RiskLimitSet array
}

/// Fixed-point multiplication: (a * b) / SCALE
/// Uses i128 intermediate to prevent overflow.
#[inline(always)]
pub fn fp_mul(a: i64, b: i64, scale: i64) -> i64 {
    ((a as i128 * b as i128) / scale as i128) as i64
}
```

#### 11 Branchless Risk Checks (~65–90 ns Total)

```rust
/// Returns a u32 reject_mask where each bit is one failed check.
/// If reject_mask == 0, the order passes. Otherwise, EVERY reason is flagged.
#[inline(always)]
pub fn check_order(state: &AccountRiskState, order: &OrderParams, limits: &RiskLimitSet) -> u32 {
    let mut reject: u32 = 0;
    
    reject |= ((state.flags & KILLED) != 0) as u32;                          // Check 0: Kill switch
    reject |= ((order.qty > limits.max_order_qty) as u32) << 1;              // Check 1: Max order qty
    reject |= ((order.notional > limits.max_order_notional) as u32) << 2;    // Check 2: Max order notional
    reject |= ((state.gross_notional + order.notional > limits.max_gross) as u32) << 3; // Check 3: Max gross
    reject |= ((state.open_order_count >= limits.max_open_orders) as u32) << 4; // Check 4: Max open orders
    reject |= (price_collar_violated(order, limits) as u32) << 5;            // Check 5: Price collar
    reject |= (is_restricted_instrument(order, limits) as u32) << 6;         // Check 6: Restricted
    reject |= (requires_locate(order, limits) as u32) << 7;                  // Check 7: Locate required
    reject |= (is_self_match(order, state) as u32) << 8;                     // Check 8: Self-match prevention
    reject |= (is_duplicate_clordid(order) as u32) << 9;                     // Check 9: Duplicate ClOrdID
    reject |= (gcra_rate_exceeded(&state.gcra_orders) as u32) << 10;         // Check 10: GCRA rate limit
    
    reject
}
```

### 5.3 Crate: `fingate-route` (~1,500 LOC)

#### 6-Stage Routing Pipeline

```
STAGE 0: CLASSIFY (~15 ns)
  MsgType → Priority Lane assignment
  LANE 0: RISK_REDUCING (cancels, cancel-replaces) — strict priority, unmetered
  LANE 1: ORDERS (new orders, replaces) — DRR fairness across pods
  LANE 2: QUERIES (order status, positions) — best-effort, shed first

STAGE 1: PRE-TRADE RISK (~40–90 ns)
  → fingate-risk::check_order()
  → fail-closed: if risk crate panics, all orders REJECTED

STAGE 2: VENUE RESOLUTION (~20 ns)
  Tag 56 (TargetCompID) → VenueId lookup (dense array, not HashMap)

STAGE 3: SESSION SELECTION
  Order flow:     HRW(account, venue, instrument) → deterministic session
  Non-order flow: P2C + EWMA + in-flight depth → least-loaded session

STAGE 4: ADMISSION CONTROL (~16 ns)
  Hierarchical GCRA: Firm → Venue → Account → Strategy → MsgClass
  ~4 ns per level × 4 levels = ~16 ns total

STAGE 5: SEQUENCE, PERSIST, TRANSMIT
  Assign MsgSeqNum → WAL append → group commit → io_uring TX
```

#### GCRA (Generic Cell Rate Algorithm)

```rust
/// Single GCRA instance. 24 bytes. No heap allocation.
/// Replaces token buckets with mathematically exact rate limiting.
pub struct Gcra {
    /// Theoretical Arrival Time of next cell
    tat: i64,           // nanoseconds (monotonic)
    /// Emission interval: 1/rate in nanoseconds
    emission_interval: i64,
    /// Maximum burst tolerance in nanoseconds
    burst_tolerance: i64,
}

impl Gcra {
    /// Check if a message is allowed. ~4 ns.
    #[inline(always)]
    pub fn check(&mut self, now_ns: i64) -> bool {
        let new_tat = core::cmp::max(self.tat, now_ns) + self.emission_interval;
        if new_tat - now_ns > self.burst_tolerance {
            return false; // Rate exceeded
        }
        self.tat = new_tat;
        true
    }
}
```

### 5.4 Crate: `fingate-killswitch` (~1,200 LOC)

#### 6-Layer Kill Switch Architecture

| Layer | Mechanism | Latency | Works if userspace wedged? | Implementation |
|:---:|:---|:---:|:---:|:---|
| L1 | `AtomicU32` epoch flag per message | ~1–2 ns | No | Inline check in hot path |
| L2 | FIX Mass Cancel (`35=q` / `35=CA`) | ms (venue RTT) | No | `fingate-fix` builder |
| L3 | FIX Logout → Cancel-on-Disconnect | ms | No | Session SM transition |
| L4 | `tc-egress` eBPF program → `TC_ACT_SHOT` | ~100 ns | **Yes** | `bpf/killswitch.bpf.c` |
| L5 | TCP RST + `ip link set down` | µs | **Yes** | Netlink API |
| L6 | Hardware GPIO dead-man switch | µs | **Yes** | `/dev/gpiochip` ioctl |

#### eBPF Kill Switch Program

```c
// bpf/killswitch.bpf.c — loaded by libbpf-rs
// Attached to tc-egress on venue-facing NIC

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);  // 0 = NORMAL, 1 = ARMED (drop all)
} kill_switch_map SEC(".maps");

SEC("tc/egress")
int kill_switch(struct __sk_buff *skb) {
    __u32 key = 0;
    __u64 *armed = bpf_map_lookup_elem(&kill_switch_map, &key);
    if (armed && *armed == 1) {
        return TC_ACT_SHOT;  // DROP packet at kernel level
    }
    return TC_ACT_OK;
}
```

### 5.5 Crate: `fingate-audit` (~1,000 LOC)

#### Audit Trail Chain

```
Record N:  chain_hash = BLAKE3(chain_hash_{N-1} || record_bytes_N)
Every 1000 records: CHECKPOINT with Ed25519 signature over chain_hash
Every 1 hour: RFC 3161 TSA timestamp over latest CHECKPOINT
Archival: S3 Object Lock (WORM, Governance mode, 7-year retention)
```

#### Compliance Evidence Pack Generator

```bash
$ fingate compliance-pack --regulation sec-15c3-5 --period 2026-Q3 --output report.pdf
  ✓ Pre-trade risk configuration dump
  ✓ Kill switch drill logs (weekly)
  ✓ Audit trail integrity verification (BLAKE3 chain)
  ✓ Rate limit configuration per venue
  ✓ Session uptime and failover logs
  Generated: report.pdf (142 pages) + evidence.json.gz (23 MB)
```

### 5.6 Phase 3 LOC Summary

| Crate | Estimated LOC |
|:---|:---:|
| `fingate-risk` | ~1,800 |
| `fingate-route` | ~1,500 |
| `fingate-killswitch` | ~1,200 |
| `fingate-audit` | ~1,000 |
| eBPF programs (`bpf/`) | ~200 |
| **Phase 3 Total** | **~5,700** |

---

## 6. PHASE 4 — ECOSYSTEM & DEVELOPER EXPERIENCE (WEEKS 35–46)

### 6.1 Sprint Breakdown

| Week | Sprint | Deliverables |
|:---:|:---|:---|
| 35–36 | **S4.1: fingate-cli** | `fingate tune`, `fingate dev`, `fingate replay`, `fingate killswitch --drill` |
| 37–38 | **S4.2: fingate-wasm** | WASM plugin sandbox (wasmtime AOT, fuel metering) |
| 39–40 | **S4.3: fingate-telemetry** | Per-core HdrHistogram, Latency Blame Engine, USDT probes |
| 41–42 | **S4.4: fingate-operator** | Kubernetes operator (kube-rs), CRDs, admission webhooks |
| 43–44 | **S4.5: SDK (Rust + C + Python)** | Client SDKs with zero-FIX abstraction |
| 45–46 | **S4.6: Venue Packs × 12+ & Ghost Mode** | Venue Pack registry, Ghost Mode shadow diffing |

### 6.2 Crate: `fingate-wasm` (~1,200 LOC)

```rust
/// WASM plugin hook points in the routing pipeline.
pub enum HookPoint {
    PreRisk,       // Before risk checks (enrich order)
    PostRisk,      // After risk checks pass (custom validation)
    PreRoute,      // Before venue/session selection
    PostRoute,     // After routing decision (logging, metrics)
    OnFill,        // On execution report received (position tracking)
}

/// Fuel-metered WASM execution. Deterministic. Sandboxed.
pub struct WasmPlugin {
    engine: wasmtime::Engine,       // AOT-compiled
    module: wasmtime::Module,
    fuel_limit: u64,                // Max instructions per invocation (~10,000)
    timeout: Duration,              // Hard wall-clock timeout (1ms default)
    memory_limit: usize,            // Max WASM linear memory (1 MiB)
}
```

### 6.3 Crate: `fingate-telemetry` (~1,500 LOC)

#### Latency Blame Engine

```
Per-order latency decomposition with hardware timestamps:

T_total = T_ring_transit + T_parse + T_risk + T_route + T_wal + T_io_submit + T_wire + T_venue_rtt

Each segment is individually timestamped:
  T1: Pod writes to SPSC ring         (hw_timestamp from Env)
  T2: Shard reads from SPSC ring      (hw_timestamp)
  T3: Parse complete                   (rdtsc / clock_gettime)
  T4: Risk check complete              (rdtsc)
  T5: Route decision complete          (rdtsc)
  T6: WAL append complete              (rdtsc)
  T7: io_uring SQE submitted           (rdtsc)
  T8: Venue ACK received               (hw_timestamp)

Blame assignment: if T8 - T7 > 80% of T_total → blame is on venue wire/processing.
Contractual SLO: FinGate guarantees T7 - T1 < X µs (internal segment only).
```

### 6.4 Crate: `fingate-operator` (~1,500 LOC)

#### Custom Resource Definitions (CRDs)

```yaml
apiVersion: fingate.io/v1
kind: Venue
metadata:
  name: coinbase-prime
spec:
  pack: coinbase-prime:1.2.0
  connection:
    host: fix.prime.coinbase.com
    port: 4198
    ssl: true
  riskPolicy: conservative-crypto
---
apiVersion: fingate.io/v1
kind: RiskPolicy
metadata:
  name: conservative-crypto
spec:
  maxOrderQty: 100_000
  maxGrossNotional: 10_000_000
  maxOpenOrders: 500
  priceCollarPct: 5.0
  rateLimit:
    ordersPerSecond: 30
---
apiVersion: fingate.io/v1
kind: FinGateCluster
metadata:
  name: production
spec:
  replicas: 2  # active + standby
  shardCount: 4
  venues:
    - coinbase-prime
    - okx-v5
    - binance-spot
```

### 6.5 Client SDKs (~3,000 LOC total across languages)

#### Rust SDK API

```rust
use fingate_sdk::{Client, Transport, NewOrder, Side};

#[tokio::main]
async fn main() -> Result<()> {
    // Connect via shared memory (sub-500ns hop)
    let gw = Client::connect(Transport::SharedMem {
        name: "fingate.default",
    }).await?;
    
    // Get a session handle (no FIX knowledge needed)
    let sess = gw.session("coinbase-prime-prod").await?;
    
    // Send an order (~300ns to the SPSC ring)
    let order_id = sess.send(NewOrder {
        symbol: "BTC-USD",
        side: Side::Buy,
        qty: 1.5,
        price: Some(67_250.00),
        time_in_force: TimeInForce::GoodTillCancel,
    }).await?;
    
    // Stream execution reports
    let mut fills = sess.subscribe_fills();
    while let Some(fill) = fills.next().await {
        println!("Fill: {} @ {}", fill.qty, fill.price);
    }
    
    Ok(())
}
```

**DX pitch:** _"Your strategy is 40 lines and knows nothing about sequence numbers, heartbeats, or rate limits."_

### 6.6 Phase 4 LOC Summary

| Crate / Component | Estimated LOC |
|:---|:---:|
| `fingate-cli` | ~1,500 |
| `fingate-wasm` | ~1,200 |
| `fingate-telemetry` | ~1,500 |
| `fingate-operator` | ~1,500 |
| SDKs (Rust + C + Python + Java + Go + C++) | ~3,000 |
| Ghost Mode (added to `fingate-core`) | ~600 |
| Venue Packs × 12 (TOML configs) | ~1,200 |
| **Phase 4 Total** | **~10,500** |

---

## 7. PHASE 5 — PERFORMANCE FRONTIER & RESEARCH (ONGOING)

### 7.1 Deliverables (No Fixed Timeline)

| Item | Description | Est. LOC |
|:---|:---|:---:|
| **Solarflare Onload integration** | `LD_PRELOAD` tuning guide, test harness | ~200 |
| **ef_vi / TCPDirect** | Solarflare native API for ~1.5–3µs TCP | ~1,500 |
| **AF_XDP market data plane** | UDP multicast ingestion via XDP sockets | ~1,200 |
| **Order State Ledger** | Normalized order state stream + drop-copy fan-out | ~1,500 |
| **PGO + BOLT pipeline** | Profile-Guided Optimization + Binary Optimization | ~300 (scripts) |
| **FPGA research** | SmartNIC offload feasibility study | ~0 (research) |
| **PTP clock discipline** | `linuxptp` integration for hardware timestamping | ~400 |
| **Phase 5 Total** | | **~5,100** |

---

## 8. CROSS-CUTTING CONCERNS

### 8.1 Memory Allocation Discipline (All Phases)

| Rule | Enforcement |
|:---|:---|
| Zero heap allocation after warmup | Custom `GlobalAlloc` wrapper: `panic!()` if alloc occurs while `IN_HOT_PATH` thread-local flag is set. Run in CI nightly. |
| Pre-allocate everything at startup | `mlockall(MCL_CURRENT \| MCL_FUTURE)`, `MAP_POPULATE`, explicit pre-fault loops |
| Hugepages for all ring buffers | 2 MiB THP via `madvise(MADV_HUGEPAGE)` for SPSC rings; 1 GiB explicit for resend arena |
| No `String` on hot path | `&[u8]` + `bstr` crate for FIX field values |
| Bounded collections only | `ArrayVec`, `heapless::Vec`, `SmallVec` — never `Vec::push` on hot path |

### 8.2 Build Configuration

```toml
# Cargo.toml [profile.release]
[profile.release]
opt-level     = 3
lto           = "fat"       # Full link-time optimization
codegen-units = 1            # Single codegen unit for maximum inlining
panic         = "abort"      # No unwinding overhead
debug         = 1            # Keep debug symbols for perf/profiling
strip         = "none"       # Preserve symbols for USDT probes

# Per-crate overflow protection
[profile.release.package.fingate-risk]
overflow-checks = true       # NEVER allow silent integer overflow in risk
```

### 8.3 CI Pipeline

```
┌─────────────────────────────────────────────────────────────┐
│ CI STAGE 1: Correctness                                      │
│  cargo fmt --check                                           │
│  cargo clippy -- -D warnings                                 │
│  cargo test (all unit + integration tests)                   │
│  cargo test --release (release-mode integration tests)       │
│  cargo miri test -p fingate-ring (undefined behavior check)  │
│  cargo +nightly kani -p fingate-ring (formal verification)   │
│  cargo fuzz run -p fingate-fix (5 minute fuzz session)       │
├─────────────────────────────────────────────────────────────┤
│ CI STAGE 2: Safety                                           │
│  cargo deny check (license + advisory audit)                 │
│  cargo vet (supply chain verification)                       │
│  SBOM generation (cyclonedx-rust)                            │
│  Zero-alloc gate (run hot-path benchmark with panic alloc)   │
├─────────────────────────────────────────────────────────────┤
│ CI STAGE 3: Performance (Nightly, REF-PROD hardware)         │
│  Open-loop benchmark sweep (10k → saturation)                │
│  Criterion microbenchmarks (SIMD, risk, GCRA, ring)          │
│  Latency regression detection (>5% p99.9 regression = FAIL)  │
│  DST harness: 100,000 simulated trading days with faults     │
└─────────────────────────────────────────────────────────────┘
```

---

## 9. EVIDENCE LADDER & CLAIM DISCIPLINE

| Tier | Meaning | Language Allowed | Example |
|:---:|:---|:---|:---|
| **E0** | Design intent only | "Planned for v0.5" — NEVER in benchmark table | FPGA offload, WASM plugins |
| **E1** | Microbenchmarked (`criterion.rs`) | "In-memory, single-core, criterion, [exact spec]" | SIMD SOH scan: 12–20 ns |
| **E2** | End-to-end on REF-PROD, open-loop, HdrHistogram | "Measured" — full claims allowed | Service Demand: ~300 ns |
| **E3** | Third-party reproduced | "Independently verified by [X]" | Customer benchmark report |
| **E4** | Contractual SLO | Put it in the MSA | T7 - T1 < 5 µs at p99.9 |

---

## 10. ANTI-GOALS

| Do NOT Build | Why |
|:---|:---|
| Smart Order Routing (SOR) | Customer alpha, regulated, different product. Ship plugin ABI instead. |
| Userspace TCP stack | Correctness risk >> 3 µs gain. Use AMD Solarflare Onload (`LD_PRELOAD`). |
| Managed/hosted service (early) | Self-hosted is the core differentiator vs. NYFIX/Rapid Addition. |
| Matching engine / OMS / EMS | Different buyer persona, kills engineering focus. |
| Market data normalization (Phase 1–3) | Enter later via AF_XDP multicast plane in Phase 5. |
| Windows support | Zero ICP demand. All targets run Linux in production. |
| Nanosecond claims without HW timestamps | This is what caused the last technical review failure. |
| Any p50 marketing | You sell p99.9 deterministic tail latency, not median. |

---

## 11. RISK REGISTER

| Risk | Impact | Probability | Mitigation |
|:---|:---|:---|:---|
| io_uring CVE → banned by customer | High | Medium | Ship 3 I/O backends (io_uring, epoll, kqueue). Default to epoll. |
| SIMD parser bugs (undefined behavior) | Critical | Low | Kani proofs, Miri, 24/7 fuzzing, `#[cfg(test)]` scalar-only mode |
| Venue changes FIX dialect without notice | Medium | High | Venue Pack versioning, automated conformance tests, alerting |
| Single-engineer bus factor | Critical | Medium | Exhaustive documentation (this doc), DST seed reproducibility |
| eBPF verifier rejects kill switch program | Medium | Low | Pre-verified BPF bytecode, pinned kernel version, fallback to L5 |
| Customer demands Windows support | Low | Low | Decline. Document anti-goal. macOS REF-DEV covers developer needs. |

---

## GRAND TOTAL LOC ESTIMATE

| Phase | Duration | Estimated LOC |
|:---|:---:|:---:|
| **P0: Measurement & Env** | 4 weeks | ~600 ✅ |
| **P1: Core Data Plane** | 12 weeks | ~13,600 |
| **P2: Session & HA** | 10 weeks | ~7,400 |
| **P3: Risk & Compliance** | 8 weeks | ~5,700 |
| **P4: Ecosystem & DX** | 12 weeks | ~10,500 |
| **P5: Performance Frontier** | Ongoing | ~5,100 |
| **GRAND TOTAL** | **~46 weeks** | **~42,900 LOC** |

> [!NOTE]
> LOC estimates include production code + unit tests + integration tests. Excludes generated code, CI scripts, and documentation markdown.
