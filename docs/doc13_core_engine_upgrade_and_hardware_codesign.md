# Document 13: FinGate Core Engine Upgrade Spec — Market-Leader Parity & Hardware-Software Hybrid Co-Design

> **Engineering Architecture & Systems Research Dossier**  
> **Goal:** Upgrade [`FinGate`](file:///Users/ashum9/projects/FinGate) from an OS-kernel prototype into a bare-metal, kernel-bypass, hardware-co-designed gateway matching or beating **OnixS C++**, **Chronicle FIX**, and **Exegy SREX**, while introducing novel **FPGA/DPU/TEE Hardware Hybrid Research** for compliance and AI execution safety.  
> **Ground-Truth Baseline (Apple Silicon M-Series, Latest Release Run Observed):**  
> Parse `267.0 ns` | 5-Check Risk `309.6 ns` | WAL (Page Cache) `375.1 ns` | In-Mem Multiplexer `1.06 µs` | Loopback OS TCP RTT `36.99 µs` | 6-Layer Kill Switch (1k orders) `23.94 µs` | Drop-Copy `489.7 ns`.

---

## 1. Unfiltered Benchmark Audit: FinGate Today vs. Market Leaders

Before optimizing, we separate **In-Memory Processing Speed** from **Full Network Wire-to-Wire Latency**—never conflating the two:

| Platform | Layer / Runtime | Parse + Core Pipeline | Network Wire-to-Wire RTT | Determinism & Allocations | What FinGate Needs to Match/Surpass |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Exegy `nxFramework`** | Pure Silicon FPGA (AMD Alveo) | **~13.9 ns** tick-to-trade (STAC-T0) | Sub-µs (Direct MAC/PHY) | Absolute hardware clock | Hybrid FPGA stateless pre-filter (Sec 4.1) |
| **OnixS C++** | Zero-Alloc C++ + Kernel Bypass | ~100 ns internal send; **~1.14 µs** overall | **~1.17 µs** half-RTT (~5.9M msg/s) | Zero heap alloc; SIMD | SIMD scanner + Thread-per-core + `ef_vi`/DPDK |
| **Exegy SREX** | Optimized C++/Java Library | Multi-venue normalized | **~2 – 3 µs** mean | Very low variance | Lock-free pipeline + Kernel bypass |
| **Chronicle FIX** | Off-Heap Java + Chronicle Queue | Nanosecond flyweight parse | **~2.4 – 4.0 µs** p99 RTT | Near-zero GC (off-heap) | Already beats on 0-GC; match RTT via `AF_XDP`/DPDK |
| **FinGate (Today)** | **Rust + Tokio + OS TCP Kernel** | **267 ns parse + 309 ns risk = ~1.06 µs core** | **~36.99 µs** *(OS Loopback TCP)* | **0 heap allocs** in parser/risk; **`Arc<Mutex>`** in `ingress.rs` | **Remove `Mutex`, add SIMD, replace Tokio TCP on hot path** |
| **QuickFIX C++** | Open-Source C++ | ~280 ns internal; **5.59 µs** send | ~2.28 µs half-RTT / ~6–10 µs | Heap allocations (tail spikes) | **FinGate already beats core processing speed ~5x!** |
| **QuickFIX/J** | Open-Source Java | Object allocations | **~50 – 60+ µs** RTT | High JVM GC tail jitter | FinGate already faster & deterministic |

### The 6 Concrete Bottlenecks Found in FinGate's Current Codebase

1. **Mutex Contention in [`SessionShieldTcpServer`](file:///Users/ashum9/projects/FinGate/src/shield/ingress.rs#L29-L31):**
   Currently, every connection task acquires three async `tokio::sync::Mutex` locks (`multiplexer: Arc<Mutex<...>>`, `risk: Arc<Mutex<...>>`, `wal: Arc<Mutex<...>>`) per order! Under multi-pod contention, lock handoffs and async `.await` wakeups ruin tail latency (`p99.9`).
2. **Tokio Multi-Thread Work Stealing & OS Kernel TCP (`~36.99 µs`):**
   Standard OS `TcpListener`/`TcpStream` invokes kernel context switches, `epoll`/`kqueue` syscalls, and TCP/IP stack copies costing ~30–35 µs.
3. **Dynamic String Keys in Routing Tables ([`src/shield/multiplexer.rs`](file:///Users/ashum9/projects/FinGate/src/shield/multiplexer.rs#L35-L37) & [`src/risk/engine.rs`](file:///Users/ashum9/projects/FinGate/src/risk/engine.rs#L80-L84)):**
   `ClOrdIdRouter` uses `HashMap<String, PodOrderMetadata>` and `format!("{}-{}-{:08}", ...)`, triggering heap allocations on every new order registration (`1.06 µs` core vs target `< 300 ns`).
4. **Scalar Byte Iteration in [`FixWireView`](file:///Users/ashum9/projects/FinGate/src/fix/wire.rs):**
   Linearly loops byte-by-byte looking for `=` and `0x01` (`~267 ns` mean for 143 bytes). Modern AVX-512 / NEON SIMD inspects 16–64 bytes per cycle.
5. **Wall-Clock Timing Syscalls ([`src/shield/ingress.rs`](file:///Users/ashum9/projects/FinGate/src/shield/ingress.rs#L168)):**
   Calling `SystemTime::now()` per frame adds unnecessary vDSO/syscall cost compared to calibrated CPU `RDTSC` instruction counters.
6. **Userspace Stubs for Layer 5 & 6 ([`src/killswitch/layers.rs`](file:///Users/ashum9/projects/FinGate/src/killswitch/layers.rs)):**
   [`KernelPacketDropHook`](file:///Users/ashum9/projects/FinGate/src/killswitch/layers.rs) currently tracks atomic userspace booleans rather than executing actual Linux XDP maps or `io_uring` async disk flushes.

---

## 2. Upgrade Phase 1: Bare-Metal Software Rust (Matching `OnixS C++` Core Speed)

These upgrades require **zero specialized hardware** and pull FinGate's in-memory pipeline from **1.06 µs down to ~250–400 ns**:

### 2.1 Shared-Nothing Thread-Per-Core Sharding + Wait-Free SPSC Rings
* **Kill `Arc<Mutex<...>>` Completely:** Partition `AccountRiskState`, `ClOrdIdRouter`, and venue sessions across isolated, pinned CPU cores (`core_affinity`, `isolcpus=2-7`, `nohz_full=2-7`, `rcu_nocbs=2-7`, Hyper-Threading OFF).
* **Cross-Core Messaging:** Ingress I/O threads communicate with Risk/Router cores and Async WAL/Drop-Copy workers strictly via cache-line-aligned (`#[repr(align(64))]`) **Wait-Free Single-Producer Single-Consumer (SPSC) Ring Buffers** (e.g., `rtrb`). Zero mutexes, zero syscalls on core handoff (`~15–30 ns`).

### 2.2 SIMD Vectorized FIX & Binary SBE Scanner (`FixWireView v2`)
* **x86-64 AVX-512 / AVX2 Path:** Scan 64 bytes per cycle using `_mm512_loadu_si512` + `_mm512_cmpeq_epi8_mask` for `SOH (0x01)` and `= (0x3D)`, extracting field offsets with trailing-zero count intrinsics (`trailing_zeros()`).
* **ARM64 / Apple Silicon NEON Path:** Scan 16–64 byte strides with `vceqq_u8` (`std::arch::aarch64`) for native M-series / AWS Graviton parity.
* **Branchless Integer/Decimal Parsing:** Parse fixed-point prices and quantities without branches or heap allocations.
* **Target Performance:** Cut wire parsing from `267.0 ns` down to **~60–120 ns** (on par with C++ AVX-512 parsers).

### 2.3 Fixed-Width Stack Identifiers & Pre-Allocated Arena Slabs
* Replace `String` keys in [`ClOrdIdRouter`](file:///Users/ashum9/projects/FinGate/src/shield/multiplexer.rs) and [`PreTradeRiskEngine`](file:///Users/ashum9/projects/FinGate/src/risk/engine.rs) hot paths with:
  * Packed `[u8; 32]` / `u128` fixed inline IDs + `u64` FNV/wyhash keys.
  * Pre-allocated slab pools mapped on **`2MB` / `1GB` Linux HugePages (`MAP_HUGETLB`)** + `mlockall(MCL_CURRENT | MCL_FUTURE)` to permanently eliminate TLB misses and page faults.

### 2.4 Asynchronous `io_uring` Group-Commit WAL (Durable Without Hot-Path Stalls)
* **Problem Solved:** Right now `SyncMode::Fsync` stalls the calling thread for **15–45 µs** per order, while `SyncMode::None` buffers in OS Page Cache (`~375 ns`) without immediate disk flush.
* **Solution:** Use `io_uring` on a **separate pinned persistence core**. The execution core pushes the 48-byte `FGWL` record into an SPSC shared ring buffer in **~40 ns**, and the dedicated I/O core executes continuous batched `io_uring` SQE writes with `IORING_FSYNC_DATASYNC`—delivering real NVMe persistence with **zero tail-latency impact** on the trading thread!

### 2.5 Calibrated `RDTSC` Hardware Timing
* Replace per-order `SystemTime::now()` / `Instant::now()` calls on hot-path GCRA (`gcra_tat_ns`) and telemetry histograms with direct CPU Time Stamp Counter reads (`core::arch::x86_64::_rdtsc` / `cntvct_el0` on ARM64), calibrated at startup against monotonic wall clock (`~5–8 ns` read vs `20–40 ns` vDSO syscall).

---

## 3. Upgrade Phase 2: Kernel-Bypass Networking (Closing `37 µs` -> `1.3–5 µs`)

Standard OS TCP sockets cannot go below ~15–35 µs RTT reliably under load. To match **OnixS C++ (~1.17 µs)** and **Exegy SREX (~2–3 µs)** wire-to-wire, FinGate adopts a dual-tier Linux network backend behind a single trait:

| Tier | Network Engine | Expected Wire-to-Wire RTT | When to Deploy | Trade-Off |
| :--- | :--- | :---: | :--- | :--- |
| **Tier 2A** | **`AF_XDP` Zero-Copy + `aya-rs` eBPF** | **~3.5 – 6.5 µs** | Cloud/Linux co-lo where standard Linux tooling (`ip`, `ethtool`, Kubernetes/Docker observability) is required. | Slight P99.9 tail variance vs DPDK (`~74%` higher median RTT than DPDK), requires Intel/Mellanox zero-copy NIC driver. |
| **Tier 2B** | **Solarflare `ef_vi` / CTPIO or `rust-dpdk`** | **~1.3 – 2.5 µs** | Pure bare-metal co-location (NSE, CME, Binance Tokyo/SG bare metal) competing head-to-head with C++ HFT shops. | Dedicated polling core hits 100% CPU; requires custom userspace TCP/UDP stack (`F-Stack` / `smoltcp`-tuned or raw exchange UDP/TCP). |

### Making Kill Switch Layer 5 Real (`aya-rs` Production Linux XDP)
Replace the userspace mock hook for [`KernelPacketDropHook`](file:///Users/ashum9/projects/FinGate/src/killswitch/layers.rs) with a compiled **Rust eBPF XDP program (`aya-ebpf`)**:
* Reads a pinned shared BPF `Array` / `HashMap` (`/sys/fs/bpf/fingate_kill_xdp`).
* When [`KillSwitchEngine`](file:///Users/ashum9/projects/FinGate/src/killswitch/layers.rs) trips Layer 1, it writes `1` into the BPF map (and/or blocks egress via `TC` eBPF hook).
* **Result:** NIC driver rings drop packets **in the kernel driver before `sk_buff` allocation**—literally zero bytes touch socket memory!

---

## 4. Phase 3: Out-of-the-Box Hardware Research & Silicon Co-Design

Every low-latency vendor writes C++ or FPGA logic. **Where can FinGate innovate asymmetrically—using modern hardware capabilities that incumbents ignore?** Here are **3 genuine hardware-software co-design architectures** for FinGate's R&D roadmap:

### Research Pillar A: Hybrid FPGA / SmartNIC Gatekeeper + Pinned Rust Stateful Core
*(Solving the "Pure FPGA State Wall")*

* **Why Pure FPGAs Fail at Complex Gateways:** Vendors like **Exegy `nxFramework`** achieve `~14 ns` inline checks on AMD Alveo FPGAs—*but* pure FPGAs hit massive limits when managing dynamic multi-pod Cancel-on-Disconnect state, cross-venue Drop-Copy reconciliation, dynamic AI anomaly limits, or portfolio Option Greeks (limited on-chip BRAM/URAM and weeks of Verilog/HLS recompilation per strategy change).
* **The Hybrid Co-Design Architecture:** Split responsibility cleanly across PCIe DMA:
  1. **Hardware Silicon Tier (AMD Alveo / FPGA SmartNIC Edge — `< 50–200 ns`):**
     * Decodes fixed-offset binary SBE / NNF headers and FIX `35=D` lengths on the wire.
     * Enforces **Stateless & Register-Backed Hard Gatekeeping** directly in FPGA combinatorial LUTs:
       * `KillSwitch Bitmask Register` (1 clock cycle hardware packet drop on breach).
       * `Max Qty` & `Max Notional` ceiling per `Account/AlgoID`.
       * `Hardware GCRA Counter` (enforces NSE 10 OPS / exchange rate limits at line rate).
     * Any order failing hardware gatekeeping is dropped at PHY/MAC **before ever crossing the PCIe bus!**
  2. **Host Rust Stateful Tier (Pinned Cores + Lock-Free DMA Ring — `~1–2 µs`):**
     * Tracks full complex state: multi-pod `ClOrdID` tables, COD grace timers, Drop-Copy fill matching, Option Greeks, and Off-Hot-Path AI dynamic throttling.
     * Continuously writes updated `Credit Remaining`, `Reference Price Collar`, and `Kill Bitmask` values down into the FPGA's **PCIe BAR0 mmap registers** every few microseconds.

```text
[Strategy Pods / AI Bots]
         |
         v  (Orders over Wire)
+-------------------------------------------------------------------------+
| SMARTNIC / FPGA EDGE GATEKEEPER (< 100 ns hardware pipeline)            |
|  - Decode SBE / FIX header at wire speed                                |
|  - Check PCIe BAR0 Shadow Registers: [Kill Bit? | Qty Cap? | GCRA? ]    |
|  -> BREACH? Drop Packet at NIC Hardware + Trigger Physical Wire Cancel! |
+-------------------------------------------------------------------------+
         | (Valid Frames via Zero-Copy PCIe DMA Ring)
         v
+-------------------------------------------------------------------------+
| PINNED RUST STATEFUL CORE (~300 ns in-memory + Off-Hot-Path AI Plane)   |
|  - Multi-Pod Multiplexer & Cancel-on-Disconnect (COD) Grace             |
|  - Cross-Venue Drop-Copy Reconciler (100ms Drift Auto-Halt)             |
|  - Updates FPGA BAR0 Shadow Limits & Feeds DPU RDMA Compliance Vault    |
+-------------------------------------------------------------------------+
```

### Research Pillar B: BlueField DPU Offload + RDMA Out-of-Band Tamper-Proof Compliance
*(Zero-Jitter Durability & Unbypassable Logging)*

* **Hardware Concept:** Use an **NVIDIA BlueField-3 DPU** (SmartNIC with dedicated ARM cores + isolated memory + RDMA engine).
* **Mechanism:**
  * Host Rust trading cores push raw wire frames & risk verdicts into a lock-free DMA ring buffer.
  * The **BlueField DPU ARM subsystem independently** computes cryptographic hash chains, replicates `WriteAheadLog` segments over **RoCEv2 / RDMA** to a write-once storage node, and runs the out-of-band Drop-Copy & AI anomaly sidecar **without consuming a single clock cycle or cache line of the Host x86 trading CPU!**
* **Breakthrough Benefit:** Even if the host trading application panics (`SIGSEGV`) or is overloaded, the **DPU remains alive on standby power**, emits `35=q`/`35=F` emergency cancels on the network wire itself (hardware COD!), and guarantees 0 bytes of audit trail loss!

### Research Pillar C: Hardware-Attested "Zero-Trust Pre-Trade Risk" (Confidential Compute TEE + TPM 2.0)
*(A Category-Defining Regulatory & Investor Moat)*

* **The Unsolved Compliance Problem Globally (SEC / SEBI / Prime Brokers):**
  When a rogue bot or prop trader blows up a market (e.g., flash crash), regulators ask: *"Prove to us you didn't disable or tweak your risk checks before the trade, and prove these audit logs weren't edited afterward."* Today, firms offer **self-attested software logs**—which any root admin can forge.
* **The Out-of-the-Box Silicon Solution:**
  * Package FinGate's deterministic Rust Risk Core + WAL Signer inside a **Hardware Trusted Execution Environment (TEE)**: **Intel TDX**, **AMD SEV-SNP**, or **AWS Nitro Enclaves**, anchored to platform **TPM 2.0**.
  * Every startup generates a **Hardware-Signed Remote Attestation Quote (`PCR Measurement`)** proving the *exact immutable binary hash* of `PreTradeRiskEngine` and `KillSwitchEngine` executing inside encrypted CPU RAM.
  * Every [`ComplianceEvidencePack`](file:///Users/ashum9/projects/FinGate/src/risk/audit.rs) and `WriteAheadLog` checkpoint embeds that silicon-signed cryptographic quote!
* **Why Investors & Regulators Care:**
  1. **For Indian Brokers (SEBI):** Brokers can give SEBI / NSE **mathematically unforgeable proof** that AlgoID limits & 10 OPS caps were physically active inside encrypted CPU enclaves and never disabled by a rogue dealer.
  2. **For AI Hedge Funds / Prime Brokers:** An LP allocating \$50M to an autonomous AI trading fund can cryptographically verify *remote attestation* that FinGate's drawdown cap (`max loss = 2%`) is hardware-enforced inside Nitro/TDX where even the fund's own founder cannot silently turn off the guardrail!

---

## 5. Sequenced Engineering Execution Plan (What to Build When)

Do **not** buy expensive FPGAs or BlueField cards on Day 1 before getting customers. Sequence hardware mixing rationally alongside traction:

| Horizon | Milestone | Hardware Required | Latency Target | Commercial Trigger |
| :--- | :--- | :--- | :---: | :--- |
| **Now -> Month 2** | **Phase 1 Software Bare-Metal Rust:** Remove `Arc<Mutex>`, thread-per-core `rtrb` rings, `io_uring` async WAL, AVX-512/NEON SIMD parser, `[u8; 32]` keys, `RDTSC` timing. | Standard x86-64 / ARM64 servers | **< 400 ns** core pipeline | Needed immediately for professional production grade & YC/Antler design partners |
| **Month 3 – 4** | **Phase 2A Linux `AF_XDP` + Real `aya-rs` eBPF Layer 5 Kill Switch + TPM/Nitro Enclave Log Attestation.** | Standard Linux + Intel/Mellanox NIC or Cloud Nitro (`c6i` / `c7g`) | **~3.5 – 6.5 µs** RTT + real kernel XDP drop | Unlocks institutional Indian brokers, crypto MMs, and "Verifiable AI Risk Enclave" pitch |
| **Month 5 – 8** | **Phase 2B Solarflare `ef_vi` / DPDK Driver Support.** | Solarflare X2522 / DPDK bare-metal | **~1.3 – 2.5 µs** RTT (matches OnixS/Exegy SREX) | Unlocks NSE/CME/Binance co-location proprietary HFT desks |
| **Month 9+ (Series A R&D)** | **Phase 3 Hybrid FPGA/BlueField-3 DPU Silicon Gatekeeper.** | AMD Alveo FPGA / NVIDIA BlueField-3 | **< 200 ns** wire gate + host Rust core | Enterprise institutional contracts (`$100k+ ACV`) & DARPA/institutional R&D grants |
