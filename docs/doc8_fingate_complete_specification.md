# 📘 Document 8: Complete Product Specification (v4 — Post-Deep-Dive Review)
## FinGate — Self-Hosted FIX Session Broker & Order Gateway

**Entity:** PrismLabs (Built on the RustyCoders Core Engine)  
**Engineering Foundation:** Thread-per-Core Shared-Nothing Rust Engine, io_uring Async I/O, SIMD Parser  
**Date:** July 2026  

> [!IMPORTANT]
> Revised following an expert Barclays-grade systems review. Includes Part 0 measurement corrections (Little's Law queue residency fix), REF-DEV vs REF-PROD reference platform separation, Session Shield lead value proposition, and E0–E4 claim discipline.

---

## TABLE OF CONTENTS

1. [What FinGate Actually Is (Session Shield Lead)](#1-what-fingate-actually-is)
2. [Measurement Discipline & Platform Separation](#2-measurement-discipline--platform-separation)
3. [Corrected Competitive Analysis](#3-corrected-competitive-analysis)
4. [Gateway Hop Latency & Transport Modes](#4-gateway-hop-latency--transport-modes)
5. [Thread-per-Core Shared-Nothing Architecture](#5-thread-per-core-shared-nothing-architecture)
6. [2-Stage 4-Algorithm Routing Pipeline](#6-2-stage-4-algorithm-routing-pipeline)
7. [Session Correctness, WAL & Hot Binary Upgrade](#7-session-correctness-wal--hot-binary-upgrade)
8. [Pre-Trade Risk Engine & 6-Layer Kill Switch](#8-pre-trade-risk-engine--6-layer-kill-switch)
9. [Developer Experience & Cloud-Native Tooling](#9-developer-experience--cloud-native-tooling)
10. [The Unassailable Moat (15 Key Features)](#10-the-unassailable-moat-15-key-features)
11. [Realistic Target Market & Bottom-Up TAM](#11-realistic-target-market--bottom-up-tam)
12. [Implementation Roadmap (P0–P5)](#12-implementation-roadmap-p0p5)

---

## 1. WHAT FINGATE ACTUALLY IS

FinGate is the **"Nginx of Finance"** — a self-hosted, 100% native Rust FIX session broker and order gateway that decouples strategy pods from exchange session state.

**Your strategies become stateless and horizontally scalable. FinGate owns all session state.**

### Lead Value Proposition: Session Shield & N:1 Consolidation

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ WITHOUT FINGATE:                                                              │
│  Strategy pod dies → FIX session drops → Venue fires Cancel-on-Disconnect   │
│  → All resting orders cancelled → Market maker loses presence & rebates.      │
│                                                                              │
│ WITH FINGATE (SESSION SHIELD):                                               │
│  Strategy pod dies → FinGate holds exchange session (Venue notices NOTHING)  │
│  → Orders remain resting → Pod restarts, calls reconcile() → Resumes in <100ms. │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. MEASUREMENT DISCIPLINE & PLATFORM SEPARATION

> [!WARNING]
> **Measurement Correction (Part 0.1):** Saturated closed-loop benchmarks (`wrk` style) measure queue residency ($W = L/\lambda = 50 / 111,048 = 450 \mu s$), not gateway service time. FinGate reports **Service Demand** ($D \approx 9.0 \mu s$ on DEV, $\approx 180–300 ns$ on PROD) and open-loop Latency Knee Curves (HdrHistogram).

### Reference Platform Separation (Part 0.2)

| Dimension | **REF-DEV** (Dev Laptop) | **REF-PROD** (HFT Colo Node) |
| :--- | :--- | :--- |
| **Hardware** | Apple Silicon M4 / ARM Laptop | 2× Intel Sapphire Rapids / AMD Genoa (128GB RAM) |
| **NIC / Network** | Standard Kernel TCP | AMD Solarflare X3522 / Intel E810 (Onload / DPDK) |
| **OS Tuning** | macOS / Standard Linux | Linux 6.6+ LTS (`isolcpus`, `nohz_full`, `tuned-realtime`) |
| **I/O Engine** | Standard epoll / kqueue | `io_uring` (SQPOLL, NAPI busy-poll) / AMD Onload |
| **SIMD Path** | ARM NEON path | AVX2 Baseline / AVX-512 Runtime Dispatch |
| **Claim Scope** | "Runs anywhere, 50ms boot, 15MB RAM" | All microsecond and nanosecond performance claims |

---

## 3. CORRECTED COMPETITIVE ANALYSIS

FinGate competes against **gateway-class order routing appliances**, not in-process libraries (OnixS, QuickFIX).

| Feature / Metric | NYFIX | Rapid Addition | Redline OEG | Connamara EP3 | **FinGate (Us)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Architecture Category** | Managed Service | Managed / On-Prem | Managed Service | On-Prem SDK | 🏆 **Self-Hosted Docker Gateway** |
| **Added Hop Latency** | 100+ µs | ~50 µs | ~30 µs | ~20 µs | 🏆 **~3–5 µs (UDS) / ~300ns (SHM)** |
| **Session Shield (Pod Death)** | ❌ Drops session | ❌ Drops session | ❌ Drops session | ❌ Drops session | 🏆 **✅ Orders Stay Resting** |
| **Kernel Kill Switch** | ❌ Userspace only | ❌ Userspace only | ❌ Userspace only | ❌ Userspace only | 🏆 **✅ 6-Layer eBPF Drop** |
| **Hot Binary Upgrade** | ❌ Downtime | ❌ Downtime | ❌ Downtime | ❌ Downtime | 🏆 **✅ <5ms Zero Session Loss** |
| **Onboarding Time** | 4–12 weeks | 2–6 weeks | 4–8 weeks | 2–4 weeks | 🏆 **Minutes (`docker run`)** |

---

## 4. GATEWAY HOP LATENCY & TRANSPORT MODES

| Transport Mode | Added One-Way p50 | Added One-Way p99.9 | Implementation Detail |
| :--- | :---: | :---: | :--- |
| **SPSC Shared-Memory Ring** | **~250–400 ns** | **~800 ns** | Vyukov per-slot sequence ring layout, busy-spin |
| **Unix Domain Socket (UDS)** | **~3–5 µs** | **~15 µs** | `SOCK_SEQPACKET` sidecar transport |
| **Kernel TCP Loopback** | **~10–15 µs** | **~25 µs** | Standard K8s pod network |

---

## 5. THREAD-PER-CORE SHARED-NOTHING ARCHITECTURE

```
┌──────────────────────────────────────────────────────────────────────┐
│  CORE 0 (housekeeping — NOT isolated)                                │
│  control plane · Prometheus · WebSocket UI · config reload · WAL fsync│
└──────────────────────────────────────────────────────────────────────┘
┌────────────┐┌────────────┐┌────────────┐┌────────────┐
│  CORE 4    ││  CORE 5    ││  CORE 6    ││  CORE 7    │   isolcpus, nohz_full
│  SHARD 0   ││  SHARD 1   ││  SHARD 2   ││  SHARD 3   │   SCHED_FIFO, mlockall
│ owns:      ││ owns:      ││ owns:      ││ owns:      │
│  sessions  ││  sessions  ││  sessions  ││  sessions  │
│  {A,B}     ││  {C}       ││  {D,E}     ││  {F}       │
│ owns:      ││            ││            ││            │
│  accounts  ││  accounts  ││  accounts  ││  accounts  │
│  hash%4==0 ││  hash%4==1 ││  hash%4==2 ││  hash%4==3 │
│ NO LOCKS · NO ATOMICS ON HOT PATH · NO CROSS-CORE SHARED MUTABLE STATE│
└────────────┘└────────────┘└────────────┘└────────────┘
```

---

## 6. 2-STAGE 4-ALGORITHM ROUTING PIPELINE

1. **Stage 0: Classify (~15ns):** Segregates `ORDER`, `RISK_REDUCING` (cancels), and `QUERY` flow into priority lanes. Cancels never queue behind new orders.
2. **Stage 1: Pre-Trade Risk (~40–90ns):** Fail-closed 11-check verification before routing.
3. **Stage 2: Venue Resolution (~20ns):** Tag 56 lookup → `VenueId`.
4. **Stage 3: Session Selection:**
   * **Order Flow:** Rendezvous (HRW) Hash on `OrderGroupKey (account, venue, instrument)` for strict sequence ordering.
   * **Non-Order Flow:** P2C + EWMA + In-Flight Queue Depth scoring.
5. **Stage 4: Admission Control (~10ns):** Hierarchical GCRA rate limiter (Firm → Venue → Account → Strategy).
6. **Stage 5: Transmit:** Sequence assignment → WAL append → `io_uring` / AMD Onload submission.

---

## 7. SESSION CORRECTNESS, WAL & HOT BINARY UPGRADE

### WAL Architecture & Hash Chains
* Pre-allocated `mmap` records with `fsync`-before-ACK durability.
* **BLAKE3 Hash Chain:** Every record links to previous record hash for tamper-evident audit trails.
* **Torn-Write Detection:** Hardware CRC32C validation per record. Recovery in `< 100 ms`.

### Hot Binary Upgrade (Zero Session Loss)
```
New process inherits listening sockets via SCM_RIGHTS over control UDS.
Attaches to SAME shm rings and WAL mmap — zero state copy.
Transfers venue socket fds + session state snapshot.
Handover barrier < 5 ms — TCP sessions and pod connections NEVER dropped.
```

---

## 8. PRE-TRADE RISK ENGINE & 6-LAYER KILL SWITCH

### Fixed-Point Risk Calculations (~65–90ns)
Uses scaled `i64` integers (never `f32`/`f64`) across 11 branchless checks:
`Killed`, `MaxOrderQty`, `MaxOrderNotional`, `MaxGrossNotional`, `MaxOpenOrders`, `PriceCollar`, `RestrictedInstrument`, `RequireLocate`, `SelfMatchPrevention`, `DuplicateClOrdID`, `GcraRate`.

### The 6-Layer Kill Switch
1. **L1:** Userspace Atomic Flag (~1–2 ns)
2. **L2:** FIX Mass Cancel (`35=q`) (ms, venue RTT)
3. **L3:** FIX Logout (`35=5`) (ms)
4. **L4:** **Kernel eBPF `tc-egress` Drop (~100 ns)** — Drops packets at driver layer even if userspace is dead
5. **L5:** Network Link Down (`ip link set down`)
6. **L6:** Physical Hardware GPIO Dead-Man Switch

---

## 9. DEVELOPER EXPERIENCE & CLOUD-NATIVE TOOLING

* **`fingate dev` Sandbox:** Local laptop testing environment with venue simulators and 14 chaos fault injectors.
* **`fingate tune` Host Optimizer:** CLI tool to inspect and apply kernel tuning (`isolcpus`, `nohz_full`, C-states, IRQ affinity).
* **Kubernetes Operator:** CRDs (`Venue`, `RiskPolicy`, `FinGateCluster`) for declarative GitOps deployment.
* **Client SDKs:** Zero-FIX abstraction SDKs in Rust, C, C++, Python, Java, and Go.

---

## 10. THE UNASSAILABLE MOAT (15 KEY FEATURES)

1. **Deterministic Time Machine:** Bit-exact replay of any past trading day from BLAKE3 WAL.
2. **Venue Packs:** Declarative, community-maintainable, signed venue dialect & rate-limit definitions.
3. **Session Shield:** Orders stay resting on exchange when strategy pod crashes.
4. **Synthetic Cancel-on-Disconnect:** Per-pod targeted cancel on death.
5. **ClOrdID Namespace Vending:** Collision-free, reverse-mappable order IDs.
6. **Ghost Mode:** Shadow deployment with live byte-level outbound diffing.
7. **Order State Ledger:** Normalized real-time order state stream & drop-copy reconciliation.
8. **Session Warm Pool:** Pre-established TCP connections cutting recovery to ~200ms.
9. **WASM Plugin Sandbox:** Wasmtime AOT fuel-metered hooks for custom routing/risk.
10. **Latency Blame Engine:** Hardware-timestamped decomposition (FinGate vs Venue RTT) with contractual SLOs.
11. **Rate-Limit Budget API:** Exposes remaining rate tokens to strategy pods in real time.
12. **Formal Verification:** TLA+ spec for HA failover, Kani proofs for SPSC ring & risk arithmetic.
13. **Compliance Evidence Pack:** One-command PDF/JSON generation for SEC 15c3-5 and MiFID II RTS 6/25 audits.
14. **Cross-Venue Atomic Mass-Cancel:** Single-primitive global emergency order cancellation.
15. **Deterministic Multi-Tenant Fairness:** Deficit Round Robin (DRR) preventing noisy-neighbor pod starvation.

---

## 11. REALISTIC TARGET MARKET & BOTTOM-UP TAM

* **Ideal Customer Profile (ICP):** Crypto Market Makers (Wintermute, GSR, Keyrock), Mid-Tier Prop Shops (5–50 strategy pods), Fintech Brokerages.
* **Serviceable Bottom-Up TAM:** **~$9.4M / year** (`~350 target firms × $400–$600/session/month`).

---

## 12. IMPLEMENTATION ROADMAP (P0–P5)

* **P0 (Wks 1–4):** Open-loop benchmark harness, REF-DEV/REF-PROD split, Env abstraction, zero-alloc CI gate.
* **P1 (Wks 5–16):** Thread-per-core data plane, `io_uring` engine, SIMD parser, SPSC shm rings, WAL hash chains, 3 Venue Packs.
* **P2 (Wks 17–26):** Deterministic Simulation Testing (DST), HA active-passive + TLA+ spec, Hot Binary Upgrade, Session Shield.
* **P3 (Wks 27–34):** 6-layer kill switch (eBPF), audit trail TSA stamping, Compliance Evidence Pack, Latency Blame Engine.
* **P4 (Wks 35–46):** Venue Pack registry, Time Machine replay, Ghost Mode, K8s Operator, WASM plugin sandbox, Multi-language SDKs.
* **P5 (Ongoing):** Solarflare Onload/ef_vi integration, AF_XDP multicast market data plane, Order State Ledger.
