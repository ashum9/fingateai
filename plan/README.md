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

## How to Dispatch Subagents

Each file is completely self-contained with:
- Exact target files and line ranges.
- Precise code snippets or algorithms.
- Executable bash verification commands with copy-pasteable assertions.
- Explicit pass/fail criteria.
