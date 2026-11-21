# Track C: FinGate Core Engine Upgrade & Hardware-Silicon Research (10-Phase Execution Plan)

> **Target Directory:** `/Users/ashum9/projects/FinGate`  
> **Strategic Reference:** [`docs/doc13_core_engine_upgrade_and_hardware_codesign.md`](../docs/doc13_core_engine_upgrade_and_hardware_codesign.md)  
> **Observed Baseline Today (Apple Silicon Release Run):**  
> - Wire Parse ([`src/fix/wire.rs`](../src/fix/wire.rs)): **267.0 ns mean** (`209 ns` p50, scalar loops)  
> - 5-Check Risk ([`src/risk/engine.rs`](../src/risk/engine.rs)): **309.6 ns mean** (`209 ns` p50, SipHash `HashMap<String>`)  
> - WAL Append ([`src/wal/mod.rs`](../src/wal/mod.rs)): **375.1 ns mean** (`SyncMode::None` page cache; blocking `fsync` on hot thread)  
> - In-Mem Multiplexer ([`src/shield/multiplexer.rs`](../src/shield/multiplexer.rs)): **1.06 µs mean** (allocates `String` IDs + SipHash)  
> - Live TCP Ingress ([`src/shield/ingress.rs`](../src/shield/ingress.rs)): **36.99 µs mean** (OS kernel TCP + `Arc<Mutex<...>>`)  
> - Kill Switch (1k orders, [`src/killswitch/layers.rs`](../src/killswitch/layers.rs)): **23.94 µs mean** (`4` hidden allocations in Layer 2/3)  
> - Drop-Copy ([`src/reconcile/mod.rs`](../src/reconcile/mod.rs)): **489.7 ns mean**  
>
> **End-State Goal:** Achieve **sub-100 ns** parsing & risk, **< 10 µs** zero-alloc kill switch, **1.3–6.5 µs** Linux kernel-bypass wire RTT (matching **OnixS C++** / **Exegy SREX**), plus verified **TEE Attestation + DPU RDMA + Hybrid FPGA Gatekeeper** research implementations—without breaking cross-platform offline builds (`cargo test --offline`) on macOS or Linux.

---

## Master Roadmap Overview

| Phase | Domain | Core Engineering / Research Deliverable | Primary Target Metric | Environment |
| :---: | :--- | :--- | :--- | :---: |
| **C1** | Bare-Metal Rust | Lock-Free Thread-Per-Core Sharding & Unified `main.rs` Runtime | `0` `Arc<Mutex>` on hot path; unified daemon | macOS & Linux |
| **C2** | Bare-Metal Rust | Single-Pass SIMD Vectorized FIX Scanner (`NEON` / `AVX2` / `AVX-512`) & SBE Decoder | Parse `267 ns` -> **`< 95 ns`** | macOS & Linux |
| **C3** | Bare-Metal Rust | Cache-Aligned Dense Slab Risk Core (`O(1)` STP) & Fixed `[u8; 32]` Router | Risk `309 ns` -> **`< 90 ns`**; Mux `1.06 µs` -> **`< 300 ns`** | macOS & Linux |
| **C4** | Bare-Metal OS/IO | Calibrated `RDTSC`/`cntvct_el0` Clock, HugePages & `io_uring` Group-Commit WAL | Hot WAL push **`< 60 ns`** w/ real NVMe sync | macOS (fallback) / Linux (`io_uring`) |
| **C5** | Bare-Metal KillSwitch | Zero-Alloc 6-Layer Kill Switch (`[ (Layer, u64); 6 ]`) & Real `/dev/watchdog0` | Kill Switch (1k orders) `23.9 µs` -> **`< 10 µs`** | macOS & Linux |
| **C6** | Kernel Bypass | Compiled `aya-rs` Rust `eBPF / XDP` Layer-5 Drop + `AF_XDP` Zero-Copy Sockets | Linux wire RTT **`3.5 – 6.5 µs`** + `< 500 ns` XDP drop | Linux Kernel >= 5.15 |
| **C7** | HFT NIC Bypass | `ZeroCopyTransport` Trait + Bare-Metal **Solarflare `ef_vi` / DPDK** Backend | Co-lo wire RTT **`1.3 – 2.5 µs`** (OnixS parity) | Bare-Metal Linux NIC |
| **C8** | Silicon Security | Hardware-Attested Zero-Trust Risk Enclave (`TPM 2.0` / `Intel TDX` / `Nitro PCR`) | Cryptographic silicon attestation inside WAL & Audits | Nitro / TDX / Dev Enclave |
| **C9** | SmartNIC / DPU | `NVIDIA BlueField-3` DMA Compliance Vault & Autonomous DPU Dead-Man Watchdog | `0 ns` host logging jitter; NIC survives host panic | DPU / Shared-Mem Sim |
| **C10** | FPGA Co-Design | Hybrid SmartNIC/FPGA Edge Gatekeeper (`gatekeeper.sv`) + `BAR0` ABI + Verilator HIL | `< 150 ns` silicon pre-filter + full 10-phase STAC gate | Verilator / AMD Alveo |

---

## Phase C1 — Lock-Free Shared-Nothing Sharding & Unified Gateway Runtime

> **Target Files:** [`src/shield/ingress.rs`](../src/shield/ingress.rs) (L26–L33, L82–L262), [`src/main.rs`](../src/main.rs) (L16–L120), [`src/admin/control.rs`](../src/admin/control.rs), [`Cargo.toml`](../Cargo.toml)  
> **Problem Solved:** Today [`SessionShieldTcpServer`](../src/shield/ingress.rs#L26-L33) wraps `StrategyPodMultiplexer`, `PreTradeRiskEngine`, and `WriteAheadLog` inside three separate `Arc<tokio::sync::Mutex<...>>` locks acquired sequentially on every single FIX `35=D` order. Under concurrent pods, async lock contention destroys P99.9 tail latency. Meanwhile [`src/main.rs`](../src/main.rs) runs a disconnected generic TCP proxy.

### Tasks
1. **Replace `Arc<Mutex<...>>` with Wait-Free SPSC Sharded Core Loop:**
   - Add wait-free bounded SPSC ring queue (`rtrb` crate or cache-line-aligned `#[repr(align(64))]` ring buffer using `AtomicUsize` head/tail).
   - Introduce `CoreEngineWorker`: a single dedicated OS thread (`std::thread::Builder::new().name("fingate-core-0")`) owning exclusive `&mut` ownership of `PreTradeRiskEngine`, `StrategyPodMultiplexer`, and the `WriteAheadLog` handle—requiring **zero mutexes** (`Arc<Mutex>` completely deleted from critical order validation).
   - Network ingress tasks submit parsed `OrderCommand` descriptors onto lock-free ring queues and await single-shot or response-ring completion.
2. **Eliminate Per-Order `SystemTime` & `format!` in Ingress:**
   - Replace `SystemTime::now()` ([`src/shield/ingress.rs#L168`](../src/shield/ingress.rs#L168)) with pluggable `Env::now_nanos()` or cached monotonic ticker.
   - Replace `format!("EXEC-{}", out_seq)` ([`src/shield/ingress.rs#L226`](../src/shield/ingress.rs#L226)) with stack ASCII writer into fixed `[u8; 32]` buffer.
3. **Unify `traffic_gateway` Entrypoint ([`src/main.rs`](../src/main.rs)):**
   - Support `[global] mode = "session_shield" | "l4_proxy"` in [`src/config.rs`](../src/config.rs) (default preserving existing tests in `tests/integration.rs` and `tests/deploy_manifests_test.rs`).
   - Connect `KillSwitchEngine`, `PreTradeRiskEngine`, and `DropCopyReconciler` telemetry updates directly into [`ControlPlaneState`](../src/admin/control.rs#L121).

### Verification Gate (Phase C1)
```bash
cargo test --offline
cargo run --release --offline --bin fingate_month4
```
- **Pass Criteria:** 0 `tokio::sync::Mutex` locks inside `src/shield/ingress.rs` hot path; 77+ existing tests pass; `fingate_month4` multi-client loopback P99.9 tail variance drops measurably under concurrent client bursts.

---

## Phase C2 — Single-Pass SIMD Vectorized FIX & Binary SBE Wire Engine

> **Target Files:** [`src/fix/wire.rs`](../src/fix/wire.rs) (L52–L225), [`src/bin/fingate_test.rs`](../src/bin/fingate_test.rs)  
> **Problem Solved:** [`FixWireView::parse_and_validate`](../src/fix/wire.rs#L56-L154) currently scans the packet multiple times: once via `raw.contains(&SOH)` (L60), again via scalar `memchr_byte` loops (L216), again in a branching checksum loop (`if b == delim { SOH } else { b }`, L107–109), and again scanning all tags linearly.

### Tasks
1. **Single-Pass Frame Verification & Branchless Checksum:**
   - Eliminate the redundant upfront `raw.contains(&SOH)` full scan; detect delimiter in `O(1)` directly at the byte immediately following `8=FIX.x.x` (`raw[9]` for `FIX.4.x` / `raw[10]` for `FIXT.1.1`)!
   - Accumulate modulo-256 checksum across `[0..trailer_start]` **unconditionally without per-byte branches**, subtracting `delta = (delim - SOH) * tag_count_plus_1` once (or normalizing pipe bytes during SIMD pass).
2. **Dual-Architecture SIMD Scanner (Zero Unsafe Undefined Behavior):**
   - **ARM64 NEON (`#[cfg(target_arch = "aarch64")]`):** Load 16-byte chunks via `vld1q_u8`, generate bitmasks for `delim` (`vceqq_u8`) and `'='` (`vceqq_u8`), compute vectorized byte checksum sum in parallel (`vpaddlq_u8` / `vaddlvq_u8`) in the same pass!
   - **x86_64 AVX2 / AVX-512 (`#[cfg(target_arch = "x86_64")]` with `is_x86_feature_detected!` runtime dispatch):** Use `_mm256_cmpeq_epi8` / `_mm512_cmpeq_epi8_mask` + `trailing_zeros()` to scan 32–64 bytes per cycle cleanly with zero-copy slice extraction.
3. **Add Zero-Copy SBE Binary Wire View (`SbeWireView<'a>`):**
   - Add deterministic zero-copy header parser (`block_length: u16`, `template_id: u16`, `schema_id: u16`, `version: u16`) for **CME iLink 3** and **Binance SBE** alongside FIX 4.4 (`#[repr(C, packed)]` safe little-endian reads).

### Verification Gate (Phase C2)
```bash
cargo test --offline --test fix_month1_test
cargo run --release --offline --bin fingate_test
```
- **Pass Criteria:**
  - `FixWireView::parse_and_validate` mean latency improves from `267.0 ns` to **`< 95 ns`** (ARM64 Apple Silicon / AVX2+ Linux), with **0 heap allocations**.
  - All 1,000 chaos seeds (`fix_month1_test`) and Garbled Frame checks (`Invariant I1`) remain 100% pass.

---

## Phase C3 — Cache-Aligned Dense Slab Risk Core (`O(1)` STP) & Fixed Routing Table

> **Target Files:** [`src/risk/engine.rs`](../src/risk/engine.rs) (L46–L240), [`src/shield/multiplexer.rs`](../src/shield/multiplexer.rs) (L20–L115), [`src/bin/fingate_month3.rs`](../src/bin/fingate_month3.rs), [`src/bin/fingate_month4.rs`](../src/bin/fingate_month4.rs)  
> **Problem Solved:** [`PreTradeRiskEngine::check_order`](../src/risk/engine.rs#L118-L240) performs two `String` SipHash `HashMap` lookups per order (L128, L132), an unbounded SipHash `HashSet<u64>` insert/lookup, and an `O(N)` linear scan across `Vec<RestingOrder>` for Self-Trade Prevention (L202). [`ClOrdIdRouter`](../src/shield/multiplexer.rs#L32-L80) executes `format!` + `String` hashing on every order.

### Tasks
1. **Dense Integer Slot Addressing in `PreTradeRiskEngine`:**
   - Separate control-plane setup from hot-path `check_order_fast(account_slot: u16, symbol_slot: u16, ...)` using fixed pre-allocated `Vec<AccountRiskState>` / `[AccountRiskState; MAX_ACCOUNTS]` and `Vec<InstrumentRiskConfig>` (keeps backwards-compatible `&str` wrapper for existing unit tests!).
   - Index directly in **1 memory fetch (~1 ns)** instead of dual SipHash lookups (~80–120 ns).
2. **`O(1)` Constant-Time Self-Trade Prevention (STP):**
   - Maintain a flat cache-aligned `(symbol_slot, trading_group_id)` table storing `best_resting_bid: AtomicU64` and `best_resting_ask: AtomicU64` alongside resting hashes. A crossing order checks **one single branch (`price >= best_ask` or `price <= best_bid`)** in **< 5 ns** instead of iterating `Vec<RestingOrder>`.
3. **Lock-Free Fixed-Capacity Open-Addressed `ClOrdID` Duplicate Ring:**
   - Replace dynamically growing `HashSet<u64>` with a fixed power-of-2 flat array ring (`[u64; 65536]` + generation epochs) using Fibonacci hashing (`key.wrapping_mul(0x9E3779B97F4A7C15) >> shift`) — predictable constant-time duplicate detection with zero heap resizes during trading hours.
4. **Zero-Allocation Stack ID Formatting in `ClOrdIdRouter`:**
   - Store `[u8; 32]` fixed inline buffers + open-addressed `u64` flat table mapping `(pod_slot, pod_clordid_hash)` -> `wire_seq: u64`, formatting wire IDs directly into stack scratch buffers without `format!()`.

### Verification Gate (Phase C3)
```bash
cargo test --offline --test risk_month3_test --test shield_month4_test
cargo run --release --offline --bin fingate_month3
cargo run --release --offline --bin fingate_month4
```
- **Pass Criteria:**
  - `PreTradeRiskEngine` 5-check mean drops from `309.6 ns` to **`< 90 ns`** (p99 `< 150 ns`).
  - `fingate_month4` In-Memory Multiplexer + Risk mean drops from `1.06 µs` to **`< 300 ns`**.

---

## Phase C4 — Calibrated `RDTSC`/`cntvct_el0` Clock, HugePages & `io_uring` Group-Commit WAL

> **Target Files:** [`src/env.rs`](../src/env.rs) (L9–L77), [`src/wal/mod.rs`](../src/wal/mod.rs) (L20–L28, L220–L255), [`src/bin/fingate_month2.rs`](../src/bin/fingate_month2.rs), [`deploy/systemd/fingate.service`](../deploy/systemd/fingate.service)  
> **Problem Solved:** Using `Instant::now()` / `SystemTime::now()` invokes OS/vDSO overhead across hot-path timers, while `WriteAheadLog` forces users to choose between non-flushed Page Cache (`~375 ns`, `SyncMode::None`) or thread-stalling `fdatasync()` (`15–45 µs`, `SyncMode::DataSync`).

### Tasks
1. **Hardware Cycle Counter Clock (`HardwareTscClock`):**
   - Implement direct cycle-counter timestamping:
     - `x86_64`: `_rdtsc()` / `rdtscp` (`core::arch::x86_64`).
     - `aarch64`: `mrs x0, cntvct_el0` + `cntfrq_el0` inline assembly (`~4–8 ns` read latency, zero kernel entry).
   - Perform a 20 ms startup calibration against `Instant::now()` to compute fixed-point `(scale_num, shift)` so `tsc_to_ns(cycles)` requires only one integer multiply + bitshift. Integrate behind `Env` in [`src/env.rs`](../src/env.rs).
2. **Memory & Core Pinning Helpers (`src/sys/baremetal.rs`):**
   - Add Linux `#[cfg(target_os = "linux")]` initialization helpers:
     - Core pinning via `libc::sched_setaffinity`.
     - Memory locking via `libc::mlockall(MCL_CURRENT | MCL_FUTURE)` + HugePage slab allocation (`MAP_HUGETLB` with graceful fallback when `/proc/sys/vm/nr_hugepages` is 0).
3. **Async Off-Thread Group-Commit WAL (`SyncMode::AsyncGroupCommit`):**
   - Hot thread serializes the 48-byte `FGWL` header + hardware `CRC32C` + hash-chain step into a **wait-free SPSC ring buffer** (`< 60 ns` hot-path push).
   - A dedicated background persistence thread drains batched records (1–64 frames per batch) and submits them:
     - On Linux (`feature = "io_uring"`): via `io_uring` SQE (`WRITE` + `IORING_OP_FSYNC` with `IORING_FSYNC_DATASYNC`).
     - On macOS / fallback: batched `BufWriter::write_all` + periodic `file.sync_data()`.
   - Update `fingate_month2.rs` to benchmark **all 3 tiers side-by-side**: `PageCache`, `BlockingSync`, and `AsyncGroupCommit`.

### Verification Gate (Phase C4)
```bash
cargo test --offline --test venue_month2_test --test env_test
cargo run --release --offline --bin fingate_month2
```
- **Pass Criteria:**
  - `HardwareTscClock` drift vs `Instant::now()` `< 0.01%` over 1 second, read latency `< 15 ns`.
  - WAL `AsyncGroupCommit` hot-path enqueue **`< 80 ns` mean** with verified crash-recovery EOF truncation passing 100%.

---

## Phase C5 — Zero-Alloc Kill Switch (`< 10 µs`) & Real Linux Hardware Watchdog

> **Target Files:** [`src/killswitch/layers.rs`](../src/killswitch/layers.rs) (L36–L261), [`src/bin/fingate_month5.rs`](../src/bin/fingate_month5.rs)  
> **Problem Solved:** Inspection of [`src/killswitch/layers.rs`](../src/killswitch/layers.rs) revealed 4 remaining allocations inside `execute_emergency_shutdown`: `Vec::with_capacity(6)` (L79), `Vec::with_capacity(128)` (L99), `format!()` inside `build_mass_cancel_frame` (L204–210), and `format!()` inside `build_logout_frame` (L216–222). Furthermore Layer 6 (`/dev/watchdog0`) is still a no-op stub.

### Tasks
1. **True Zero-Allocation 6-Layer Path:**
   - Store reusable pre-allocated byte scratch arrays inside `KillSwitchEngine` (or thread-local cache-padded buffers) + fixed `[ (KillSwitchLayer, u64); 6 ]` timings array (`layers_inline` alongside serialized export).
   - Rewrite [`build_mass_cancel_frame`](../src/killswitch/layers.rs#L203) -> `build_mass_cancel_frame_into(&mut [u8]) -> usize` and [`build_logout_frame`](../src/killswitch/layers.rs#L215) -> `build_logout_frame_into(&mut [u8]) -> usize` with zero `String`/`format!()` allocations.
   - Vectorize Layer 2's 1,000-order modulo-256 `CheckSum (10)` summation using the SIMD sum helper from Phase C2 + unrolled prefix copy (`b"8=FIX.4.4\x019=..."`), leaving **0 allocations across all 1,000 orders**.
2. **Real Linux Hardware Watchdog Hook (`LinuxWatchdogHook`):**
   - Implement `#[cfg(target_os = "linux")]` [`HardwareWatchdogTripHook`](../src/killswitch/layers.rs#L240) targeting `/dev/watchdog0`: opens FD with `O_WRONLY`, sends magic close/keepalive `ioctl(WDIOC_SETOPTIONS, WDIOS_DISABLECARD)` or triggers configurable GPIO/IPMI script on unrecoverable engine stall, falling back safely to `DefaultHardwareWatchdogHook` when hardware device is absent in containers/macOS.

### Verification Gate (Phase C5)
```bash
cargo test --offline --test killswitch_month5_test
cargo run --release --offline --bin fingate_month5
```
- **Pass Criteria:**
  - `fingate_month5` 1,000-order Kill Switch mean drops from `23.94 µs` to **`< 10.0 µs`** (generating 1,000 byte-valid `35=F` frames + `35=q` + `35=5` + `SO_LINGER=0` RST).
  - Peak heap allocations during `execute_emergency_shutdown` == **0 bytes** (verified via counting global allocator test).

---

## Phase C6 — Compiled `aya-rs` Rust `eBPF / XDP` Layer 5 & `AF_XDP` Zero-Copy Sockets

> **Target Files:** New workspace crate `crates/fingate-xdp-ebpf/` (`no_std` BPF), `src/killswitch/layers.rs` (`LinuxEbpfDropHook`), `src/transport/af_xdp.rs`  
> **Hardware / OS Scope:** Compiles & activates cleanly on **Linux Kernel `>= 5.15`** (`#[cfg(target_os = "linux")]`); cleanly gated with trait mocks on macOS developer machines.

### Tasks
1. **Real Rust eBPF XDP Program (`crates/fingate-xdp-ebpf/src/main.rs` using `aya-ebpf`):**
   - Define pinned eBPF array map `FINGATE_KILL_STATE` (`/sys/fs/bpf/fingate_kill_xdp`) indexed by venue port / interface.
   - On inbound Ethernet/IPv4/TCP ingress (`#[xdp]`), parse ETH+IP+TCP offsets bounds-checked for the Linux verifier: if `FINGATE_KILL_STATE[0] == 1` for monitored exchange ports, immediately return **`xdp_action::XDP_DROP`** before Linux allocates an `sk_buff`.
2. **Wire `LinuxEbpfDropHook` into Layer 5 ([`src/killswitch/layers.rs`](../src/killswitch/layers.rs)):**
   - Replace `DefaultKernelDropHook` on Linux with `aya::maps::Array` loader updating map index `0 -> 1` in **`< 500 ns`**.
   - Add `aya` + Linux XDP integration test harness runnable inside privileged Docker / Linux CI VM (`ip link set dev lo xdpgeneric ...` loopback verification).
3. **`AF_XDP` Zero-Copy Socket Transport (`src/transport/af_xdp.rs`):**
   - Register page-aligned `UMEM` DMA ring buffers + Fill/Completion/RX/TX rings via `socket(AF_XDP)` + `setsockopt(XDP_UMEM_REG)`.
   - Steer trading port traffic cleanly into user-space `UMEM` rings using `ethtool -N` / XDP `XDP_REDIRECT` into `XSKMAP`.

### Verification Gate (Phase C6)
```bash
# macOS / Standard Host: compile & pass unit suite cleanly
cargo test --offline
# Linux CI / Bare-Metal Host: verify BPF verifier load & generic XDP loopback drop
cargo xtask build-ebpf && cargo test --features linux-ebpf -- --ignored test_xdp_loopback_drop
```
- **Pass Criteria:**
  - Linux kernel BPF verifier loads XDP bytecode cleanly with 0 verifier errors.
  - Real packets on loopback `lo` interface drop at `XDP` driver level within `< 1 µs` when Layer 5 fires.
  - `AF_XDP` zero-copy loopback RTT measures **`3.5 – 6.5 µs`**.

---

## Phase C7 — Zero-Copy Transport Trait + Bare-Metal `Solarflare ef_vi / DPDK` Backend

> **Target Files:** New module `src/transport/mod.rs`, `src/transport/tokio_tcp.rs`, `src/transport/dpdk.rs`, `src/transport/efvi.rs`, `src/shield/ingress.rs`  
> **Goal:** Eliminate the `~35 µs` kernel socket boundary permanently on bare-metal trading servers—achieving **1.3–2.5 µs** wire-to-wire parity with **OnixS C++ (`~1.17 µs`)** and **Exegy SREX (`~2–3 µs`)**.

### Tasks
1. **Define Zero-Copy Polling `WireTransport` Trait (`src/transport/mod.rs`):**
   - Abstract `poll_rx_frame(&mut self, handler)` and `send_inline(&mut self, bytes: &[u8])` so `PreTradeRiskEngine`, `WriteAheadLog`, and `StrategyPodMultiplexer` execute **unchanged** across Tokio TCP, `AF_XDP`, `DPDK`, and `Solarflare ef_vi`.
2. **DPDK Userspace Polling Backend (`src/transport/dpdk.rs`, feature `"dpdk"`):**
   - Safe Rust wrapper over `librte_eal` (`rte_eal_init`, `rte_mempool_create` on HugePages, `rte_eth_rx_burst`, `rte_eth_tx_burst`) with deterministic polling loop (`while running.load()`).
   - Integrate optional lightweight userspace TCP/IP stack hook (or raw Ethernet/IP/TCP frame synthesis for fixed exchange peer sessions).
3. **Solarflare `ef_vi` + CTPIO Backend (`src/transport/efvi.rs`, feature `"efvi"`):**
   - Safe Rust FFI bindings over OpenOnload `libciul` (`ef_vi_alloc_from_pd`, `ef_vi_transmit_ctpio` for cut-through TX without DMA read latency).
   - Guard against CTPIO fallback/poison conditions cleanly as documented in NIC HFT production benchmarks (`in_order` TX queue safety).

### Verification Gate (Phase C7)
```bash
# Non-NIC build integrity check on all platforms
cargo check --all-targets --offline
# Bare-metal server w/ DPDK or Solarflare NIC:
cargo run --release --features dpdk --bin fingate_wire_bench
```
- **Pass Criteria:**
  - Single unified business-logic core compiles cleanly across all 4 transports (`tokio_tcp`, `af_xdp`, `dpdk`, `efvi`).
  - Bare-metal loopback wire-to-wire RTT hits **`<= 2.5 µs` median** on `dpdk` / `ef_vi` NIC hardware.

---

## Phase C8 — Hardware-Attested Zero-Trust Risk Enclave (`TPM 2.0 / Intel TDX / AWS Nitro`)

> **Target Files:** New module `src/attestation/mod.rs`, [`src/wal/mod.rs`](../src/wal/mod.rs), [`src/risk/audit.rs`](../src/risk/audit.rs)  
> **Research Innovation:** Solve the "self-attested log flaw"—guarantee cryptographically to **SEBI, SEC, Prime Brokers, and LPs** that `PreTradeRiskEngine` and risk thresholds were physically intact inside encrypted hardware memory and never bypassed prior to a loss.

### Tasks
1. **Silicon Attestation Provider Trait (`AttestationProvider` in `src/attestation/mod.rs`):**
   - Defines `generate_startup_quote(config_digest: [u8; 32]) -> Result<AttestationQuote>` and `sign_checkpoint(wal_root_hash: [u8; 32])`.
   - Implement three backends:
     - **AWS Nitro Enclaves (`/dev/nsm` `Attestation` ioctl)** (`feature = "nitro-enclave"`).
     - **Linux `TPM 2.0` Quote (`tpm2-tss` PCR extension of binary SHA256 + `AccountRiskConfig` canonical JSON hash)** (`#[cfg(target_os = "linux")]`).
     - **Deterministic Software Verifier (`Ed25519` / `HMAC` signed simulated PCR)** so every CI run and developer machine tests end-to-end attestation verification.
2. **Embed Silicon Quote Inside WAL & Compliance Packs:**
   - Extend `WAL` checkpoint flags (using `flags` bit in the 48-byte `FGWL` header in [`src/wal/mod.rs#L18`](../src/wal/mod.rs#L18)) to emit periodic **Attested Anchor Records** sealing `[config_sha256 | prev_hash | pcr_quote]`.
   - Embed the silicon quote & config digest inside [`ComplianceEvidencePack`](../src/risk/audit.rs#L25) alongside an offline verification command (`fingate audit --verify-attestation <pack.json>`).

### Verification Gate (Phase C8)
```bash
cargo test --offline attestation_tests
cargo run --release --offline --bin fingate_month3
```
- **Pass Criteria:**
  - Modifying 1 single byte of `RiskLimits` or `WAL` history **invalidates the attestation quote signature (`VERIFY FAIL`)** cleanly.
  - Attestation checkpoint generation runs asynchronously (`< 1 ms` once per 10,000 orders) with **0 ns overhead on the order hot path**.

---

## Phase C9 — BlueField-3 DPU Offload & Autonomous NIC Dead-Man Watchdog

> **Target Files:** New module `src/dpu/mod.rs`, `src/dpu/dma_ring.rs`, [`src/reconcile/mod.rs`](../src/reconcile/mod.rs)  
> **Research Innovation:** Offload persistent WAL replication, out-of-band Drop-Copy verification, and emergency Cancel-on-Host-Panic onto an isolated SmartNIC/DPU (e.g., **NVIDIA BlueField-3** ARM SoC) over lock-free DMA/RDMA rings—achieving **0 ns host jitter** even if host Linux crashes.

### Tasks
1. **Host-to-DPU Lock-Free DMA Telemetry Ring (`DpuSharedRing`):**
   - Define fixed `#[repr(C, align(64))]` 128-byte `DpuTelemetrySlot` struct (`seq_num`, `tsc_ns`, `msg_type`, `cl_ord_id`, `account_slot`, `notional`, `verdict`, `crc32c`).
   - Host Rust trading core writes one cache line per order (`~10–25 ns` write-combining PCIe/shared-mem store) with zero network or disk syscalls.
2. **Out-of-Band DPU Daemon (`fingate_dpu_agent` binary):**
   - Runs independently on the DPU SoC (or isolated companion process in POSIX `shm_open` local simulation mode for CI/Mac testing).
   - Consumes `DpuSharedRing` slots, verifies CRCs, writes durable WORM storage / RDMA (`libibverbs` feature), and runs [`DropCopyReconciler`](../src/reconcile/mod.rs) asynchronously.
3. **Autonomous Dead-Man Heartbeat ("Cancel-on-Host-Crash"):**
   - Host core stamps a hardware-mapped heartbeat counter every 500 µs.
   - If the host server panics (`SIGSEGV` / kernel panic / CPU hang) and misses 5 consecutive heartbeats (`2.5 ms`), the DPU agent **autonomously emits pre-staged `35=q` / `35=F` cancellations directly onto the wire** without host involvement!

### Verification Gate (Phase C9)
```bash
cargo test --offline dpu_offload_tests
```
- **Pass Criteria:**
  - Simulation test kills (`SIGKILL`) the simulated Host Worker mid-session with 25 open working orders: `fingate_dpu_agent` detects missed heartbeat within **< 5 ms** and emits byte-exact FIX cancellations autonomously.
  - Host push latency to `DpuSharedRing` `< 30 ns` mean.

---

## Phase C10 — Hybrid FPGA Edge Gatekeeper (`AMD Alveo`) + Verilator HIL Gate

> **Target Files:** New directory `hw/fpga_gatekeeper/` (`bar0_abi.h`, `gatekeeper.sv`, `sim_main.cpp`), `src/hw_sync/bar0.rs`, `tests/hw_hil_test.rs`  
> **Research Innovation:** Combine **FPGA silicon wire latency (< 50–150 ns)** for stateless safety checks with **pinned Host Rust flexibility** for dynamic multi-pod COD, Option Greeks, and AI anomaly throttling—avoiding the pure-FPGA state limits of Exegy `nxFramework`.

### Tasks
1. **Define Canonical 64-Byte PCIe `BAR0` Shadow Register ABI (`src/hw_sync/bar0.rs` & `hw/fpga_gatekeeper/bar0_abi.h`):**
   - Single cache-line (`#[repr(C, align(64))]`, 64 bytes) memory-mapped contract updated atomically by FinGate's Rust core:
     - `magic_ver: u32` (`0x4647_4857`, `"FGHW"`)
     - `global_kill_mask: u32` (Bit `0` = hard drop all TX packets in 1 clock cycle)
     - `max_order_qty: u64` (Dynamic per-order quantity cap)
     - `max_order_notional: u64` (Dynamic notional cap)
     - `price_collar_min: u64` / `price_collar_max: u64`
     - `gcra_max_ops_window: u32` / `gcra_window_cycles: u32`
     - `epoch_seq: u64` (Odd-even seqlock counter preventing torn multi-word reads in silicon)
     - `telemetry_dropped_cnt: u64` (Read-only hardware counter back to Rust!)
2. **Write Real SystemVerilog Edge Gatekeeper RTL (`hw/fpga_gatekeeper/gatekeeper.sv`):**
   - Synthesizable AXI4-Stream (`axis_tdata`, `tvalid`, `tready`, `tlast`) edge filter operating at simulated `250 MHz` (`4 ns/cycle`).
   - Parses SBE/fixed-offset order packet header (`MsgType`, `OrderQty`, `OrderPx`), checks `BAR0` registers (`global_kill_mask`, `max_qty`, `price_collar`, hardware rate counter) in **<= 4 clock cycles (~16 ns simulation latency)**.
   - Forces **`tvalid = 0` + error flag** instantly on any violation before packet leaves PHY edge.
3. **Hardware-in-the-Loop (HIL) Rust <-> Verilator Co-Simulation & STAC-Style Benchmark Gate (`tests/hw_hil_test.rs`):**
   - Compile `gatekeeper.sv` via `verilator` (gracefully skipped with clear skip message if `verilator` isn't installed, mandatory pass in Linux HW CI).
   - Drive real Rust orders + Kill Switch state updates from `src/hw_sync/bar0.rs` into the Verilated RTL model: prove that flipping Bit `0` of `BAR0.global_kill_mask` drops subsequent wire frames in **<= 4 FPGA clock cycles**, while valid frames pass cleanly through to Rust stateful modules!
   - Run full **Track C Regression & Benchmark Gate**: verify all Phases C1–C10 metrics print hardware/software latency histograms and enforce exit code `0`.

### Verification Gate (Phase C10)
```bash
cargo test --offline
# If Verilator installed (brew install verilator / apt install verilator):
verilator --cc --exe --build hw/fpga_gatekeeper/gatekeeper.sv hw/fpga_gatekeeper/sim_main.cpp
cargo test --offline --features hil-verilator --test hw_hil_test
# Full Benchmark Suite:
for b in fingate_test fingate_month2 fingate_month3 fingate_month4 fingate_month5 fingate_month6; do
    ./target/release/$b
done
```
- **Pass Criteria:**
  - Software + Hardware benchmarks meet every SLA across all 10 phases.
  - Verilator simulation verifies exact seqlock consistency and **<= 4 clock cycle** silicon gate blocking on `KillBit` and `MaxQty` breaches.
  - Zero test regressions across existing 77 tests (`cargo test --offline`).
