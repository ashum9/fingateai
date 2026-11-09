# FinGate & SessionBench Master Implementation Plans

This directory contains the modular, task-by-task implementation checklists for executing the **micro1 Eval Hackathon Submission (Part A)** and the **FinGate Production Product Hardening (Part B)**.

---

## Part A: `SessionBench` Hackathon Submission Track (Urgent Deadline)

| Plan File | Phase Description | Key Deliverables & Commands |
| :--- | :--- | :--- |
| **[`plan/a1.md`](a1.md)** | **Phase A1: Fast Parallel Live API Execution** | Multi-key discovery, OpenRouter/DeepSeek fallback, 6-worker pool, smoke test. |
| **[`plan/a2.md`](a2.md)** | **Phase A2: Wipe Synthetic Transcripts & Run Live Eval** | Purge fake JSON files, run `python3 run_eval.py --live --trials 3`, anti-fabrication audit. |
| **[`plan/a3.md`](a3.md)** | **Phase A3: Synchronize README & Video Script** | Add Video section, sync `summary_table.md`, real transcript failure quotes. |
| **[`plan/a4.md`](a4.md)** | **Phase A4: Build & Verify `sessionbench.zip`** | Zip packing (< 50MB), zero secret scan, clean-room unpack in `/tmp` & test. |

---

## Part B: `FinGate` Production Product Hardening Track

| Plan File | Phase Description | Key Deliverables & Commands |
| :--- | :--- | :--- |
| **[`plan/b1.md`](b1.md)** | **Phase B1: Fix Month 5 Kill Switch Latency** | Arena buffer allocation, eliminate `format!()` in mass cancel, reduce latency to `< 15 µs`. |
| **[`plan/b2.md`](b2.md)** | **Phase B2: Real Socket Actions in Layers 3 & 4** | Transmit wire `Logout 35=5`, call `set_linger(ZERO)` for real TCP RST, explicit kernel hooks. |
| **[`plan/b3.md`](b3.md)** | **Phase B3: Live Async TCP Ingress Listener** | Real `tokio::net::TcpListener`, dual metrics (in-memory `< 1.2 µs` vs loopback TCP `~15–35 µs`). |
| **[`plan/b4.md`](b4.md)** | **Phase B4: Final Regression Gate (All 6 Months)** | Clean offline build, 75+ unit tests passing, all 6 release benchmark binaries exit 0. |

---

## How to Dispatch Subagents

Each file is completely self-contained with:
- Exact target files and line ranges.
- Precise code snippets or algorithms.
- Executable bash verification commands with copy-pasteable assertions.
- Explicit pass/fail criteria.
