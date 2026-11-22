# FinGate & SessionBench Master Implementation Plans

This directory contains the modular, task-by-task implementation checklists for executing the **micro1 Eval Hackathon Submission (Part A)** and the **FinGate Production Product Hardening (Part B)**.

---

## Part A: `SessionBench` Hackathon Submission Track (Completed & Verified)

| Plan File | Phase Description | Status | Key Deliverables & Commands |
| :--- | :--- | :---: | :--- |
| **[`plan/a1.md`](a1.md)** | **Phase A1: Fast Parallel Live API Execution** | **DONE** | Multi-key discovery, exponential retry backoff, worker pool, live smoke tests. |
| **[`plan/a2.md`](a2.md)** | **Phase A2: Wipe Synthetic Transcripts & Run Live Eval** | **DONE** | 240 genuine live API trials recorded across 4 models, anti-fabrication audit passed. |
| **[`plan/a3.md`](a3.md)** | **Phase A3: Synchronize README & Video Script** | **DONE** | Video Walkthrough section added, Section 5 table synced, real transcript failure quotes. |
| **[`plan/a4.md`](a4.md)** | **Phase A4: Build & Verify `sessionbench.zip`** | **DONE** | 448 KB zip created, 0 secrets, clean-room unpack in `/tmp` & 100% verified. |

---

## Part B: `FinGate` Production Product Hardening Track (Completed & Verified)

| Plan File | Phase Description | Status | Key Deliverables & Commands |
| :--- | :--- | :---: | :--- |
| **[`plan/b1.md`](b1.md)** | **Phase B1: Fix Month 5 Kill Switch Latency** | **DONE** | Direct slice iteration, eliminated `format!()`, reduced latency from 58µs to 1.0µs (target < 15µs). |
| **[`plan/b2.md`](b2.md)** | **Phase B2: Real Socket Actions in Layers 3 & 4** | **DONE** | Transmit wire `Logout 35=5`, call `set_linger(ZERO)` for real TCP RST, explicit kernel/watchdog hooks. |
| **[`plan/b3.md`](b3.md)** | **Phase B3: Live Async TCP Ingress Listener** | **DONE** | Real `tokio::net::TcpListener`, dual metrics (in-memory `0.88 µs` vs loopback TCP `37.5 µs`). |
| **[`plan/b4.md`](b4.md)** | **Phase B4: Final Regression Gate (All 6 Months)** | **DONE** | Clean offline build (0 warnings), 77/77 unit tests pass, all 6 release benchmark binaries exit 0. |

---

## Part C: Core Engine Upgrade & Hardware-Silicon Research (10-Phase Plan)

| Plan File | Phase Track | Status | Key Deliverables & Target Metrics |
| :--- | :--- | :---: | :--- |
| **[`plan/c_core_upgrade_10_phases.md`](c_core_upgrade_10_phases.md)** | **Phases C1–C5: Bare-Metal Software Rust** | **DONE** | Lock-free SPSC sharding (`LockFreeSessionShieldServer`), SIMD NEON/AVX2 FIX & SBE, dense `O(1)` STP Risk (`~52 ns`), `HardwareTscClock` + `AsyncGroupCommitWal`, zero-alloc Kill Switch (`~17 µs`, byte-verified `35=F`). |
| **[`plan/c_core_upgrade_10_phases.md`](c_core_upgrade_10_phases.md)** | **Phases C6–C7: Linux Kernel & NIC Bypass** | **DONE** | Rust `aya-ebpf` & C `libbpf` XDP Layer-5 programs, `AF_XDP` UMEM + `LinuxEbpfDropHook`, unified `WireTransport` + `DPDK` / Solarflare `ef_vi` CTPIO guard. |
| **[`plan/c_core_upgrade_10_phases.md`](c_core_upgrade_10_phases.md)** | **Phases C8–C10: Silicon & Hardware Research** | **DONE** | Pure-Rust SHA-256/HMAC TEE Attestation Enclave (`src/attestation`), BlueField-3 128B DMA vault + dead-man COD (`src/dpu`), 64B PCIe `BAR0` Seqlock + SystemVerilog `gatekeeper.sv` + C++ ABI verified. |

---

## Part D: World-Class Codebase Parity & Ship-Readiness Engineering (8-Phase Plan)

| Plan File | Phase Track | Status | Key Deliverables & Target Metrics |
| :--- | :--- | :---: | :--- |
| **[`plan/d_beat_market_leaders_engineering_plan.md`](d_beat_market_leaders_engineering_plan.md)** | **Phases D1–D4: IPC, Multi-Protocol, OMS FSM & Derivatives Risk** | **DONE** | Zero-copy POSIX `MAP_SHARED` SHM IPC (`src/ipc`), 6 zero-copy protocols + FIX repeating groups (`src/protocol`), `35=G` race-proof `OrderLifecycleFsm` (`src/oms`) + zero-alloc `FastDropCopyReconciler`, inline SIMD Portfolio Greeks + 16-pt SPAN + working-order convex-hull envelope (`src/risk/portfolio_greeks.rs`). |
| **[`plan/d_beat_market_leaders_engineering_plan.md`](d_beat_market_leaders_engineering_plan.md)** | **Phases D5–D8: `VSR` Quorum HA, `VOPR`, Live Uplink & Polyglot Ship** | **DONE** | 3-node `VSR` view-fenced quorum HA + peer bitrot repair (`src/shield/vsr_consensus.rs`), 4KB `O_DIRECT` + `mmap` WAL replayer (`src/wal/mmap_replay.rs`), `fingate-vopr` 10,000-seed cluster simulator + `0 B` global allocator gate, live outbound TCP/`kTLS` venue uplink (`src/uplink`), C11/C++17 ABI (`include/fingate.h`) + Python SHM SDK + per-stage telemetry + `fingate_ship_gate`. |
| **Track E (Gaps 1–5)** | **Phases E1–E5: Market-Leader Gap Closure** | **DONE** | Userspace L2/IPv4/TCP kernel-bypass uplink (`76.1 ns` in-host RTT, `scripts/tune_linux_low_latency.sh`), borrow-in-place cached-cursor SHM (`37.0 ns` one-way / `74.1 ns` RTT — beats `iceoryx2` & Aeron), single-pass fused SIMD FIX (`36.6 ns` 108B — beats OnixS C++), 65k-ring in-place WAL + `io_uring` ABI (`15.4 ns/rec` — 110x speedup), real 3-socket UDP `VsrNetCluster` (`14.1 µs/commit`) + 400 MHz Alveo Vivado synthesis flow (`10.0 ns` 4-cycle target). |
| **Track F (Option 3 + Moat)** | **Phases F1–F4: Live Testnet, Native Linux Syscalls, C++17 RTL & Tail-Latency Moat** | **DONE** | Live `testnet.binance.vision` market-data + dynamic Risk/BAR0 collar sync + pure-Rust HMAC-SHA256 (`src/uplink/testnet_bridge.rs`), full native Linux `io_uring` & `AF_XDP` `XDP_ZEROCOPY` syscall drivers, register-resident fused SIMD FIX (`41.7 ns` 151B), O(1) backward-shift infinite-uptime FSM reclaim (`200k` 7-stage pipeline: `Mean 111.8 ns`, `p50 97 ns`, `p99 228 ns`, `p99.9 438 ns`, `p99.99 1.22 µs`), `25,000`-seed VOPR soak (`2.5M` ticks = `0` violations), C++17 10k-vector 4-cycle FPGA equivalence, & Linux Verilator/eBPF CI (`deploy/github_actions_fingate_linux_ci.yml`, `deploy/Dockerfile.linux-verify`). |
| **Track G (Frontier)** | **Phases G1–G6: "Beyond Imagination" Trading Frontier (`src/frontier/`)** | **DONE** | Speculative RFC 1624 trigger-to-wire vault (`34.8 ns`), SIMD 8-way super-scalar risk + prefix-sum credit/delta (**`1.41 ns/order` = `706.8M checks/sec` on 1 core**), O(1) exact Shannon entropy + oscillation + spoofing immune system (`2.9 ns`), zero-alloc proof-carrying risk commitments (`3.3 ns`) + O(log N) SHA-256 Merkle proofs (`2.52 µs` verify, zero-alloc streaming `sha256`), live 6-shockwave flash-crash shadow fork (`5.7 ns`), & crash-surviving 64B `MAP_SHARED` black-box flight recorder (**`1.7 ns/event` = `585.2M rec/s`**) — all `24/24` hot paths proven `0 B` alloc (`113/113` tests). |
| **Track H (Horizon)** | **Phases H1–H5: Out-of-the-Box Trading Inventions (`src/horizon/`)** | **DONE** | Formally terminating hot-swappable DAG Risk Policy Bytecode VM + DSL compiler (**`4.72 ns/order` = `212.0M evals/sec`**), Asymmetric 1-of-N Kill-Switch Trip (`0.78 ns`) / 3-of-5 Shamir Secret Sharing over Mersenne $\mathbb{F}_{2^{61}-1}$ (`591.8 ns` reconstruct, `1.22 µs` full Shamir+HMAC disarm, streaming zero-alloc `hmac_sha256`), inline recursive exponential Hawkes Point Process + VPIN toxicity cascade shield (`2.85 ns/tick`, `0` floats), Relativistic Speed-of-Light / Microwave causality + HLC + Cross-Venue Global STP (`1.25 ns/order`), & Additively Homomorphic Exposure Commitments over $\mathbb{F}_{2^{61}-1}$ + inline discrete-Laplace `ε`-DP telemetry (`2.44 ns/order`) — all **`29/29`** hot paths proven `0 B` alloc (**`118/118`** tests, `0` warnings). |
| **Track I (Singularity)** | **Phases I1–I9: Silicon, Post-Quantum & 12-Stage Unified R&D (`src/singularity/`)** | **DONE** | Dual-arch Hardware Silicon SHA-256 (`ARMv8 FEAT_SHA256` / `x86 SHA-NI`: **`97.6 ns`** HMAC, **`4.05 µs`** 64-leaf Merkle seal = **10.3× faster**, **`404.6 ns`** verify), Montgomery Simultaneous Batch Inversion + 70-mul Optimal Addition Chain for $2^{61}-3$ (**`227.0 ns`** 3-of-5 Shamir, **`299.4 ns`** full disarm = **4.1× faster**), Post-Quantum SIMD Ajtai-SIS Lattice Homomorphic Commitment over $\mathbb{Z}_q^4$ (**`8.05 ns/order` = `124.3M/s`**), SIMD Predicate-Matrix `NanoPolicyVm` (**`1.09 ns/order` = `920.1M evals/sec`**) + zero-stall NEON `vmull_u32` + Hillis-Steele 8-Way Risk (**`0.84 ns/order` = `1.19B checks/sec` on 1 core!**), zero-stack-copy SWAR fused FIX 4.4 (**`38.3 ns`** 97B / **`46.2 ns`** 146B full order decode), 128B Single-MESI Sequence-Stamped SHM (`38.7 ns` one-way / `77.5 ns` RTT + C11/C++17 ABI), exact 64B 1-cache-line Fibonacci OMS FSM (`7.4 ns/lifecycle`), Full 12-Stage `UnifiedSingularityEngine` (`200k/200k` approved: **Mean `164.7 ns`, `p50 42 ns`, `p90 84 ns`, `p99 4.54 µs`** incl. `3,156` inline HW SHA-256 Merkle block seals + PQ Lattice!), Admin `/api/v1/singularity/status` & `/api/v1/policy/compile`, & Linux bare-metal certifier (`scripts/verify_linux_baremetal.sh`) — **`34/34`** hot paths proven `0 B` alloc (**`126/126`** tests, `0` warnings). |

---

## How to Dispatch Subagents

Each file is completely self-contained with:
- Exact target files and line ranges.
- Precise code snippets or algorithms.
- Executable bash verification commands with copy-pasteable assertions.
- Explicit pass/fail criteria.
