# Document 11: FinGate India — Antler Pre-Seed & SEBI 2026 Algo Shield Blueprint

> **Strategic Path:** Option B — India Capital Markets Infrastructure ("SEBI 2025/2026 Algo-ID, Kill-Switch & Broker Risk Middleware")  
> **Target Accelerator / Investor:** Antler India (Day-Zero / Pre-Seed Fintech Infrastructure Thesis)  
> **Core Engineering Base:** Verified FinGate Rust Core ([`FinGate`](file:///Users/ashum9/projects/FinGate))  
> **Honest Baseline:** 77 verified Rust tests passing; verified core risk/WAL/kill-switch/reconcile libraries; **0 live Indian broker/NSE production deployments yet**.

---

## 1. Executive Thesis: Why This Is an Antler India Bullseye

Antler India explicitly backs **"Day-Zero infrastructure over superficial consumer apps,"** rewarding founders who demonstrate:
1. **Domain Asymmetry:** Deep systems-engineering mastery in Rust (deterministic sub-microsecond risk checks, zero-GC memory safety, cryptographic WAL audit logs).
2. **Regulatory Fluency (Legal Tailwind):** Turning strict **SEBI / RBI / NSE** mandates into unavoidable product distribution rather than viewing compliance as an obstacle.
3. **Build in India, Scale Globally:** Proving institutional risk middleware under India's ultra-high derivatives volume (NSE/BSE), then exporting the core platform to Southeast Asia, Dubai (DIFC/VARA), and global desks.

### The Forced Buying Catalyst: SEBI Circular `SEBI/HO/MIRSD/MIRSD-PoD/P/CIR/2025/0000013`
Issued in February 2025 and rolled out through **April 2026**, SEBI fundamentally re-engineered Indian algorithmic and API trading accountability:
* **Stockbrokers Are Legally Principals:** Brokers bear direct principal liability for every automated/API order hitting NSE/BSE through their pipes.
* **Algo Provider Empanelment:** Third-party algo vendors and API platforms act as agents and must be formally **empanelled with exchanges (NSE/BSE)**.
* **Unique Strategy "Number Plate" (`AlgoID`):** Every automated order must carry a unique exchange-issued **Algo ID** (reflected in 12-to-13-digit NNF ID tagging / FIX tag mappings) for instant forensic tracing.
* **Mandatory Hard Thresholds & Hosting:**
  * Strict **Static IP binding** (Primary + Secondary) mapped to broker OAuth/2FA API credentials.
  * **10 Orders Per Second (OPS)** demarcation threshold (strategies above 10 OPS or "black-box" logic with RA registration face strict pre-approval & audit controls).
  * Server-side execution & monitoring mandates so third-party algos do not run unmonitored off-grid.
* **Mandatory Per-Algo Kill Switch:** Brokers and prop desks must be able to surgically sever a malfunctioning Algo ID immediately without bringing down healthy clients on the same exchange pipe.

**The Market Pain:** While tier-1 discount brokers (Zerodha, Dhan) build massive internal infrastructure, **hundreds of mid-tier Indian stockbrokers, institutional sub-brokers, GIFT City desks, PMS managers, and boutique prop shops** run brittle 2000s-era OMS/RMS software (legacy C#/.NET/Java plugins) or lack a modern, audit-grade Algo-ID Firewall + Kill Switch layer.

---

## 2. How FinGate's Current Core Maps Directly to India (What Works Now vs. What Must Be Built)

### A. Existing FinGate Modules Reused 100% Natively

| FinGate Module | Current Code Reality (Verified) | Direct Role in India SEBI Shield |
| :--- | :--- | :--- |
| **SEBI Venue Logic** ([`src/venue/nse.rs`](file:///Users/ashum9/projects/FinGate/src/venue/nse.rs)) | Already enforces `SEBI_ALGO_TAG` (`Tag 1001`), static Primary/Secondary IP validation (`connect_ip`), `SEBI_MAX_OPS = 10` per AlgoID circuit breaker, and `35=q` AlgoID mass cancellation. | Serves as the protocol specification blueprint for the live broker/NNF enforcement proxy. |
| **Pre-Trade Risk Core** ([`PreTradeRiskEngine`](file:///Users/ashum9/projects/FinGate/src/risk/engine.rs#L79)) | Evaluates 5 inline checks in **~309.6 ns mean (209 ns p50)** with **0 heap allocations**: Fat-finger qty/notional, dynamic price collar, gross credit headroom, duplicate `ClOrdID` / Self-Trade Prevention, and nanosecond **GCRA rate limiter**. | Enforces the exact 10 OPS regulatory boundary, order-value caps, fat-finger protection, and wash-trade blocking before orders leave the broker DMZ. |
| **6-Layer Kill Switch** ([`KillSwitchEngine`](file:///Users/ashum9/projects/FinGate/src/killswitch/layers.rs)) | Executes full 6-layer shutdown across 1,000 active orders in **~23.94 µs mean (22 µs p50)**: atomic gate cutoff, real dynamic `BodyLength` + modulo-256 `CheckSum` batch `35=F` cancels + `35=q` mass cancel, FIX `35=5` logout, `SO_LINGER=0` socket RST. | Satisfies exchange/broker requirement for instant surgical per-AlgoID or whole-desk circuit breaking during runaway loops. |
| **N:1 Session Shield & COD** ([`StrategyPodMultiplexer`](file:///Users/ashum9/projects/FinGate/src/shield/multiplexer.rs#L110), [`cod_engine.rs`](file:///Users/ashum9/projects/FinGate/src/shield/cod_engine.rs)) | Multiplexes multiple pods over one exchange pipe (**1.06 µs in-memory**); tracks active orders per pod/algo; supports grace timers and selective cancellation of dead pods only. | Multiple retail/prop algorithms share limited broker TAP/NNF throughput slots cleanly. If Algo A crashes, FinGate cancels *only* Algo A's open orders. |
| **Crash-Safe Audit WAL** ([`WriteAheadLog`](file:///Users/ashum9/projects/FinGate/src/wal/mod.rs)) | Binary 48-byte headers (`FGWL`), hardware `CRC32C`, cryptographic hash-chaining, `SyncMode::None` (**~375 ns** page cache) vs `DataSync`/`Fsync` (`sync_data()` / `sync_all()`), auto-truncation of corrupt EOF tails. | Tamper-evident 5–7 year regulatory audit log proving exact microsecond timestamping of every AlgoID risk validation and rejection. |
| **Drop-Copy Reconciler** ([`DropCopyReconciler`](file:///Users/ashum9/projects/FinGate/src/reconcile/mod.rs)) | Reconciles fills by `ExecID` in **~489.7 ns mean**, detects phantom fills/overfills/cum-qty gaps, auto-halts on **>100 ms position drift**. | Eliminates silent OMS-to-Exchange state divergence on NSE F&O fills. |
| **Compliance Packager** ([`ComplianceEvidencePack`](file:///Users/ashum9/projects/FinGate/src/risk/audit.rs#L25)) | Generates `CRC32`-hashed JSON & Markdown audit reports tied to regulatory checklists. | Converts SEBI/exchange inspection audits from weeks of CSV grepping into 10-second cryptographic dossiers. |

### B. Brutal Gap Analysis: What Is Missing Today for Indian Deployment

1. **Unified Runtime Disconnect (`src/main.rs` vs `src/shield/ingress.rs`):**
   [`src/main.rs`](file:///Users/ashum9/projects/FinGate/src/main.rs) boots a raw L4 TCP byte proxy ([`listener::run_server`](file:///Users/ashum9/projects/FinGate/src/listener.rs)), while [`SessionShieldTcpServer`](file:///Users/ashum9/projects/FinGate/src/shield/ingress.rs#L26) runs FIX handling in standalone test mode generating simulated local fills. These must be unified into a single live gateway pipeline.
2. **NSE Protocol & Broker API Adapters:**
   NSE India production primarily speaks **NSE NNF / Trimmed NNF (TRIM)** binary protocols over TAP/Co-lo leased lines (with specific 12-to-13-digit NNF ID / Algo ID fields, encryption/checksum updates, and FO/CM segment formats), while broker-facing algo middleware speaks **REST/WebSocket JSON** (Kite, Dhan, Noren, XTS APIs). Today [`src/venue/nse.rs`](file:///Users/ashum9/projects/FinGate/src/venue/nse.rs) only simulates FIX 4.4 Tag `1001` in-memory.
3. **Indian Derivatives (F&O) Domain Missing from `PreTradeRiskEngine`:**
   India is the world's largest options market by contracts traded. Broker/Prop RMS engines (like **Greeksoft** or **Symphony XTS**) require:
   * **Option Greeks & Margin Checks:** Portfolio Delta/Gamma/Vega exposure, Extreme Loss Margin (ELM) / SPAN utilization, and strike-range freeze checks (`LPP` / Execution Range).
   * **SEBI Freeze Qty Splitting & Market-Wide Position Limits (MWPL / F&O Ban checks).**
   * FinGate currently checks `max_order_qty`, `max_notional`, `price_collar_bps`, `gross_credit_limit`, `STP`, and `GCRA`—not Options Greeks or NSE F&O freeze rules yet.
4. **Static IP & OAuth/2FA Broker Key Manager:**
   Live enforcement of SEBI's primary/secondary Static IP binding and mandatory pre-open daily session logout at HTTP/WS ingress.

---

## 3. Competitive Landscape in India & How FinGate Wins

| Competitor | Stack / Model | Strengths | Weaknesses FinGate Exploits |
| :--- | :--- | :--- | :--- |
| **Symphony FinTech (XTS)** | Enterprise C++ / .NET / Web APIs | Deep NSE/BSE/MCX native NNF integration, widely adopted by Indian brokers & HFT desks. | Heavy legacy enterprise deployment, monolithic licensing, expensive customizations for new SEBI circulars. |
| **Greeksoft / uTrade** | C++ / Proprietary Co-lo OMS/RMS | Specialized Options Greeks RMS, proven NSE 10G colo execution, multi-leg strategies. | Closed ecosystem; brokers cannot inspect/embed lightweight Rust risk hooks or cryptographically prove audit invariants. |
| **Custom In-House Broker RMS (Zerodha/Dhan style)** | Custom Go / C++ / Python / Postgres | Tailored to internal retail broker flows. | Small/mid brokers (100+ SEBI registered trading members) **cannot afford** a 15-person HFT systems team to build sub-ms Risk + Kill-Switch + Audit WAL from scratch. |
| **FinGate India** | **Drop-In Rust Sidecar + Modern REST/NNF Proxy** | **309 ns core risk, 24 µs kill switch, 0 GC spikes, immutable WAL + automated SEBI audit PDF/JSON packs.** | Needs native NSE TRIM/Broker API bridge + F&O freeze/Greeks checks to move from prototype to pilot. |

### Where AI Integrates Cleanly for the India Market (Off the Hot Path)
* **Zero-Latency Hot Path:** Rust enforces `AlgoID`, `10 OPS`, Static IP, Fat-Finger, and Kill Switch deterministically (`< 1 µs` core logic). **No LLM on order path.**
* **AI SEBI Compliance & Empanelment Copilot:** Automatically parses NSE exchange circulars, audits AlgoID logs (`WriteAheadLog`), answers exchange inspection queries using `ComplianceEvidencePack`, and simulates parameter changes over historical WAL tapes before touching production.
* **AI Anomaly Triage (Post-Trade Surveillance Sidecar):** Flags suspicious order-to-trade ratios (OTR spikes, spoofing patterns, rapid self-trade attempts across sub-accounts) before NSE levies daily penalties on the broker.

---

## 4. Technical Build Plan: Turning FinGate Into an India-Ready Product (6 Weeks)

### Milestone 1: Unify & Harden Gateway Runtime (Weeks 1–2)
* Wire [`PreTradeRiskEngine`](file:///Users/ashum9/projects/FinGate/src/risk/engine.rs), `WriteAheadLog`, `StrategyPodMultiplexer`, `KillSwitchEngine`, `DropCopyReconciler`, and [`ControlPlaneState`](file:///Users/ashum9/projects/FinGate/src/admin/control.rs) into [`src/main.rs`](file:///Users/ashum9/projects/FinGate/src/main.rs) (eliminating lock contention using lock-free channels/per-thread state—detailed in Document 13).
* Expose an HTTP/REST + WebSocket ingress adapter alongside FIX TCP so retail/prop Python strategies connect seamlessly while carrying authenticated `AlgoID` + Static IP headers.

### Milestone 2: NSE TRIM / Broker API Connectors + F&O Risk Rules (Weeks 3–4)
* Build **2 real live Indian connectors** (paper/sandbox first):
  1. **Broker API Proxy Adapter** (supporting an Indian broker REST/WS protocol such as Kite/Dhan/XTS Broker API) for mid-tier/algo-desk pilots.
  2. **NSE Trimmed NNF (TRIM) Packet Adapter** mapping FinGate's internal `AlgoID` and 12/13-digit NNF ID cleanly to NSE Capital Market & F&O binary struct headers.
* Add **NSE F&O Guardrails** to [`PreTradeRiskEngine`](file:///Users/ashum9/projects/FinGate/src/risk/engine.rs):
  * Auto-rejection or auto-slicing above SEBI segment **Freeze Quantity**.
  * Ban-period symbol blacklist (`MWPL > 95%`) dynamically hot-swapped via `ArcSwap`.
  * Execution Range / Dummy LPP price-band enforcement.
  * Scheduled daily **Forced Pre-Open Session Logout** (automated SEBI compliance cron inside the gateway).

### Milestone 3: Live Control-Plane Dashboard & SEBI Audit Generator (Weeks 5–6)
* Upgrade [`src/dashboard.html`](file:///Users/ashum9/projects/FinGate/src/dashboard.html) into a real-time Risk Officer Console showing:
  * Active `AlgoID`s, per-Algo OPS meters (`GCRA headroom`), active IP bindings, and live Drop-Copy net positions.
  * **One-Click Surgical Kill Switch per AlgoID** + Global Panic Button (`24 µs` shutdown).
  * One-click **"Export SEBI Inspection Dossier"** (cryptographically signed WAL trace + `ComplianceEvidencePack` PDF/JSON).

---

## 5. Antler India Go-To-Market, Co-Founder Strategy & Residency Pitch

### How Antler Evaluates & How to Play Your Cards
Antler invests **$200k–$500k pre-seed**, typically into strong 2-co-founder teams formed/validated inside their residency or arriving with deep founder-market fit.

1. **Co-Founder Alignment (Crucial!):**
   * *Your Superpower:* Deep systems Rust engineering, protocol state machines, low-latency architecture (`FinGate` + `SessionBench`).
   * *Missing Counterpart (Find via Antler or network before applying):* An **Indian Capital Markets Operator / Quant GTM Co-Founder**—ideally someone who has worked at a mid-tier brokerage RMS desk (Zerodha, Dhan, Paytm Money, Edelweiss, Kotak), NSE tech vendor (Symphony/Greeksoft/uTrade), or Mumbai/Gurgaon/GIFT City prop desk, and already holds relationships with 20+ brokerage CTOs/Heads of Risk.
2. **Design Partner Target List (Weeks 4–8 before Cohort Demo Day):**
   * **Tier 1 Targets:** SEBI-registered mid-tier brokers launching algo/API desks who need turnkey SEBI 2025/2026 compliance (AlgoID tagging + Static IP + 10 OPS + Kill Switch) without paying Symphony/uTrade ₹50L+ upfront.
   * **Tier 2 Targets:** Prop trading desks & GIFT City funds running Python/C++ strategies across NSE F&O who want deterministic guardrails, Drop-Copy reconciliation, and crash recovery.
3. **Pricing Wedge (Land & Expand):**
   * **Compliance & Risk Gateway SaaS/On-Prem License:** `₹75,000 – ₹2,50,000 / month` (`~$900 – $3,000 / mo`) per broker instance or prop desk, bundled with deployment inside the broker's DMZ / colo rack (`deploy/systemd/fingate.service` + `deploy/Dockerfile.gateway`).
4. **The Antler Pitch Hook (2-Minute Story):**
   > *"SEBI's 2025–2026 Algo regulations made every stockbroker legally liable as a Principal for automated client orders—requiring unique Algo IDs, Static IP locks, 10-OPS enforcement, and instant kill switches. Mid-tier brokers and prop desks are stuck with bloated legacy 2000s RMS software or risky custom scripts. We built **FinGate**: a bare-metal Rust pre-trade Risk & Kill-Switch Gateway executing institutional risk checks in ~300 nanoseconds, surgical 1,000-order kill switches in ~24 microseconds, and cryptographic tamper-proof SEBI audit trails out of the box."*

### Immediate Next Step Checklist for Antler Route
- [ ] Unify `src/main.rs` with the Risk + WAL + KillSwitch pipeline.
- [ ] Add REST/JSON ingress + Indian Broker API sandbox adapter (e.g., XTS / Kite / Dhan).
- [ ] Add NSE F&O Freeze Qty + Ban-list + Mandatory Pre-Open Logout rules.
- [ ] Demo live Kill Switch blocking an illegal >10 OPS / missing-AlgoID burst on live paper flow.
- [ ] Speak with 10 Indian brokerage CTOs / RMS heads & 10 Mumbai/NCR algo-desk founders to lock 2 Design Partner LOIs + potential GTM co-founder.
