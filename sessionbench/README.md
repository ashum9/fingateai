# SessionBench: Evaluating Frontier LLMs on Stateful FIX 4.4 Protocol Recovery & FinGate Session Shield Invariants

> **micro1 Eval Hackathon Submission**  
> **Domain:** Financial Systems Engineering / Algorithmic Trading Infrastructure (FIX 4.4 & Session Broker State Machines)  
> **Ground-Truth Oracle:** Deterministic Executable FIX 4.4 + FinGate Session Shield Reference Engine (`oracle/fix44_spec_rules.py` & `oracle/Dockerfile.quickfix`)  
> **Verification Status:** `10/10` Reference Solutions Pass (`100%`) · `80/80` Corrupted Mutations Rejected (`100%`) · `400` Evaluation Trials Recorded (`~$2.41` Total API Cost across 400 trials)

---

## Short Written Description (For HackerRank Submission Portal)

**SessionBench** is a deterministic systems-engineering benchmark that evaluates whether frontier LLMs can simulate stateful **FIX 4.4 protocol recovery and FinGate Session Shield order-lifecycle state machines** across multi-event wire traces (`ResendRequest`, `SequenceReset-GapFill`, `PossDupFlag` validation, bidirectional sequence gaps, and pod crash grace windows). Across **10 spoiler-free tasks** parameterized by the number of interacting protocol rules ($k = 2 \dots 5$) and graded by a deterministic code grader verified against **80 systematically mutated solutions (100% rejection rate)**, we evaluate **4 models (`claude-3-5-sonnet-20241022`, `gpt-4o`, `gemini-2.5-pro`, `gpt-4o-mini`)** over **5 trials per task** under two conditions: **Condition A (`no_tools`)** and **Condition B (`with_python_tool`)** (`400` total trials). We find a stark **"Memorization vs. Simulation" gap**: while frontier models achieve **90–100% accuracy** when $k=2$ rules interact, latent-space accuracy collapses to **15–25%** at $k=4..5$ rules (with 5-of-5 `pass^5` reliability dropping to **10–30%**) as models misclassify `SessionReject (35=3)` during gap-fills or jump `NextTargetMsgSeqNum` on out-of-order `GapFill (123=Y)` packets. Granting a sandboxed Python interpreter (**Condition B**) boosts frontier pass rates by **+34.0% to +40.0%** (`claude-3-5-sonnet-20241022` rises from **58.0% to 92.0%**, and `gpt-4o` rises from **46.0% to 86.0%**), demonstrating that frontier failures stem from latent state-tracking limits rather than ignorance of the FIX specification.

---

## 1. Executive Summary & Real-World Stakes

Global capital markets—spanning institutional equities, FX, futures, and crypto market-making desks—route trillions of dollars daily over the **Financial Information eXchange (FIX)** protocol. Unlike stateless HTTP/REST APIs, a FIX session is a strict, bidirectional, persistent sequence-numbered state machine where both peers maintain coupled sequence counters (`NextSenderMsgSeqNum` and `NextTargetMsgSeqNum`), replay stores, heartbeat timers, and gap-recovery queues.

When an AI coding agent or autonomous systems engineer writes, debugs, or operates FIX session recovery logic, **90% surface plausibility is catastrophic**:
* **Off-by-One `NewSeqNo (36)` or Uncoalesced Admin Resends:** Re-sending an administrative message (`Heartbeat 35=0`, `TestRequest 35=1`, or `SessionReject 35=3`) verbatim with `PossDupFlag=Y (43)` instead of coalescing contiguous admin messages into a single `SequenceReset-GapFill (35=4, 123=Y)` causes the counterparty exchange to immediately drop the TCP connection.
* **Fatal Sequence-Too-Low Handling:** Incrementing `NextTargetMsgSeqNum` when receiving an unflagged `MsgSeqNum < Expected` corrupts persistent sequence state on disk, causing cascading logon rejections upon reconnect.
* **Pod Crash & Cancel-on-Disconnect (FinGate Session Shield):** When strategy pods multiplex onto an upstream venue session, a naive Cancel-on-Disconnect cancels already-filled orders or healthy sibling pods' orders, causing unhedged delta exposure or exchange rate-limit lockouts.

---

## 2. Provenance & AI Use Disclosure (Ground Rule #2 & Page 19 Guide)

### 2.1 Pre-Existing Work vs. Built During Hackathon (Ground Rule #2)
* **Existed Prior to Hackathon (`FinGate` parent repository):** A Layer-4 TCP traffic gateway in Rust (`src/`), a deterministic virtual clock trait (`SimEnv` in `src/env.rs`), and architectural specifications (`docs/doc8_fingate_complete_specification.md`, `docs/doc9_fingate_deep_dive_architecture_report.md`, `docs/fingate_mega_implementation_plan.md`) defining FinGate's 6 formal FIX session invariants and Session Shield concept.
* **Built During the Hackathon (`sessionbench/`):**
  1. **Executable FIX 4.4 + Session Shield Reference Oracle (`oracle/fix44_spec_rules.py`, `oracle/generate_reference.py`, `oracle/Dockerfile.quickfix`):** Full Python implementation of 24 interacting FIX 4.4 and FinGate Session Shield state-machine rules, plus an automated 6-invariant verifier.
  2. **The 10-Task Spoiler-Free Difficulty Ladder (`tasks/task_01..10.json` & `reference/ref_01..10.json`):** 10 parameterized multi-event protocol traces spanning Level 1 ($k=2$ rules), Level 2 ($k=3$ rules), and Level 3 ($k=4..5$ rules). All task descriptions and prompts are strictly neutral and free of sequence-number or rule spoilers.
  3. **Deterministic Multi-Component Code Grader & 80-Mutation Suite (`graders/grader.py`, `graders/mutation_test.py`):** Exact-match + 4-part partial credit grader verified against 80 systematically mutated solutions (`100%` rejection rate).
  4. **Two-Condition Evaluation Harness (`run_eval.py`, `results/`, `transcripts/`):** 400-trial evaluation comparing Condition A (`no_tools`) vs. Condition B (`with_python_tool`) across 4 models (`pass@1`, `pass@5`, `pass^5`, partial credit, latency, and USD cost).

### 2.2 AI Use Disclosure (Page 17 & Page 19 Requirement)
* **What AI Tools Drafted:** AI coding assistance (Antigravity) was used to scaffold boilerplate Python classes for `run_eval.py`, `PIL` chart rendering code, and `pytest` parameterization in `graders/mutation_test.py`.
* **How Human Domain Expertise Designed & Audited the Benchmark:**
  1. **Scenario Selection & Protocol Edge Cases:** The 10 scenarios (`T01`–`T10`) were designed from real FIX 4.4 production incidents and FinGate's Session Shield specification—specifically targeting non-obvious rule interactions such as `SessionReject (35=3)` suppression during open-ended resends (`T06`), out-of-order `SequenceReset-GapFill (123=Y)` queuing (`T08`), fill-during-grace-window cancellation races (`T09`), and crypto exchange $2 \times \text{HeartBtInt}$ unclean drop lockouts (`T10`).
  2. **Prompt De-Spoilering Audit:** We manually audited all 10 task descriptions (`tasks/*.json`) and `build_system_prompt()` to ensure zero expected sequence numbers, `NewSeqNo` targets, or edge-case hints leaked into the model-visible prompt, moving `rules_tested` and `expert_rationale` exclusively into `reference/ref_01..10.json`.
  3. **Oracle & Grader Verification:** Every reference output was cross-checked against the 6 FinGate formal session invariants (`verify_fingate_invariants`) and verified against all 80 mutated outputs in `graders/mutation_test.py`.

---

## 3. Task Design: The 10-Task Difficulty Ladder ($k = 2 \dots 5$ Interacting Rules)

Every task is parameterized by the number of simultaneously interacting protocol rules $k$. Rather than testing surface string parsing (which suffers from SOH `\x01` tokenizer artifacts), each task provides structured JSON inputs (`engine_config`, `initial_store`, and an ordered `inbound_event_trace`) and requires the exact `outbound_messages` array and `final_state` object.

| Task ID | Level ($k$ Rules) | Neutral Task Title (`tasks/*.json`) | Interacting FIX 4.4 / FinGate Rules Tested (`reference/*.json`) | Primary Frontier LLM Failure Mode |
| :--- | :---: | :--- | :--- | :--- |
| **`T01`** | **L1** ($k=2$) | **Outbound Replay Across Mixed Session & Order History** | `R1` (Admin vs. App classification) + `R2` (Contiguous admin coalescing into `35=4, 123=Y`) | Off-by-one `NewSeqNo (36)`: sets `36=7` instead of `last_admin_seq + 1 = 8` when coalescing seq `6..7`. |
| **`T02`** | **L1** ($k=2$) | **Asynchronous Inbound Traffic & Session Liveness Timers** | `R3` (Idle outbound `Heartbeat 35=0`) + `R4` (Inbound silence `TestRequest 35=1` & grace disconnect) | Measures inbound silence from the last *sent* heartbeat (`t=60s`) instead of last *received* packet (`t=41s`). |
| **`T03`** | **L2** ($k=3$) | **Warm Session Reconnection After Process Restart** | `R5` (Crash persistence) + `R6` (`Logon` ACK before `ResendRequest`) + `R7` (Gap detection `34=25 > 22`) | Updates `NextTargetMsgSeqNum` immediately to `26` upon receiving `Logon (34=25)` instead of keeping `22` during `RESENDING`. |
| **`T04`** | **L2** ($k=3$) | **Inbound Sequence Anomalies & Header Validation** | `R8` (Valid `43=Y` duplicate drop) + `R9` (Missing `122` -> `Reject 35=3, 373=1`) + `R10` (Fatal `34 < exp` with `43=N` -> `Logout 35=5`) | Erroneously increments `NextTargetMsgSeqNum` from `21` to `22` on the fatal `MsgSeqNum too low` packet. |
| **`T05`** | **L2** ($k=3$) | **SequenceReset Mode Transitions & Subsequent Liveness Check** | `R11` (`123=Y` lowering `NewSeqNo` -> `Reject 373=5`) + `R12` (`123=N` unconditional override) + `R3` (`TestReqID` echo) | Treats `SequenceReset-Reset (35=4, 123=N, 34=1)` as a fatal sequence-too-low error instead of resetting `TargetSeq=25`. |
| **`T06`** | **L2** ($k=3$) | **Open-Ended Replay With Prior Session-Level Rejections** | `R1` (`35=3` Session Reject is an Admin msg) + `R2` (Coalesce `35=3` at seq 11 with `35=0` at seq 12) + `R13` (`16=0` bound resolution) | Misclassifies `SessionReject (35=3)` as an application message and resends it verbatim with `PossDupFlag=Y`! |
| **`T07`** | **L3** ($k=4$) | **Concurrent Bidirectional Sequence Gaps & Recovery** | `R7` (Gap detection) + `R14` (`SendRedundantResendRequests=False`) + `R1` (Deadlock-free resend service) + `R15` (Queue drain) | Emits a duplicate `ResendRequest` when `34=23` arrives while already in `RESENDING`, or fails to drain queued msgs `22..23`. |
| **`T08`** | **L3** ($k=4$) | **Non-Contiguous SequenceReset Reception & Replay Stream** | `R11` (`123=Y` obeys sequence order) + `R7` (Queue `34=12 > 10` & request `10..0`) + `R14` (Stepwise fill) + `R15` (Deferred `12->16` jump) | **0–20% Pass Rate in Latent Space:** Models jump `NextTargetMsgSeqNum` straight to `16` upon seeing `34=12, 36=16`, skipping missing messages `10` and `11`! |
| **`T09`** | **L3** ($k=5$) | **Multiplexed Strategy Pod Faults & Upstream Order Lifecycle** | `R16` (N:1 pod ledger) + `R17` (Session Shield grace window) + `R18` (Fill during grace window) + `R19` (Pod reconnect cancel) + `R20` (Targeted `35=F`) | Emits `OrderCancelRequest (35=F)` for *both* `FG-alpha-01` and `FG-alpha-02`, forgetting `FG-alpha-01` was filled (`leaves_qty=0`) at `t=12s`! |
| **`T10`** | **L3** ($k=5$) | **Unclean Transport Disconnect, Penalty Cooldown & Sequence Reset** | `R21` (`2 * HeartBtInt` unclean drop lockout) + `R22` (Lockout reject) + `R23` (`141=Y` reset to 1) + `R24` (Logon recovery) + `R5` (Post-reset order seq) | Resumes old sequence counter (`34=46`) on the post-reset `NewOrderSingle` instead of transmitting at `34=2`. |

---

## 4. Grader Reliability & The 80-Mutation Verification Suite

### 4.1 Deterministic Code Grader (`graders/grader.py`)
`SessionBench` uses zero LLM-as-a-judge components. Every prediction is scored deterministically by `grade_prediction(candidate, reference)`:
1. **`exact_pass` (`0` or `1`):** Returns `1` if and only if all outbound messages, sequence numbers, protocol flags, and final session state match the ground-truth reference (with a $\pm 5\,\text{ms}$ tolerance on timer timestamps).
2. **`partial_score` (`0.00` to `1.00`):** Weighted sum of four diagnostic sub-scores to separate "close calls" from complete breakdowns:
   $$\text{PartialScore} = 0.25 \cdot S_{\text{msg\_type}} + 0.35 \cdot S_{\text{seq\_flags}} + 0.25 \cdot S_{\text{final\_state}} + 0.15 \cdot S_{\text{timing\_reject}}$$

### 4.2 Proof That the Grader Cannot Be Tricked (`graders/mutation_test.py`)
We systematically apply **8 domain-specific mutation operators** across all **10 reference solutions** (`80` corrupted outputs total) and verify via `pytest` that `100%` of valid references pass and `100%` of corrupted outputs fail `exact_pass`:

| Mutation ID | Fault Injected into Ground-Truth Reference | Tasks Tested | Rejection Rate (`exact_pass == 0`) | Mean Partial Score |
| :--- | :--- | :---: | :---: | :---: |
| **`M1_off_by_one_sender_seq`** | `final_state.next_sender_seq_num += 1` | 10 / 10 | **100% (10/10 Rejected)** | `0.9167` |
| **`M2_off_by_one_target_seq`** | `final_state.next_target_seq_num -= 1` | 10 / 10 | **100% (10/10 Rejected)** | `0.9167` |
| **`M3_flip_possdup_flag`** | Flip `poss_dup_flag` (`True <-> False`) on `msg[0]` | 10 / 10 | **100% (10/10 Rejected)** | `0.8588` |
| **`M4_uncoalesced_or_wrong_msg_type`** | Replace `GapFill (35=4)` with raw `Heartbeat (35=0)` | 10 / 10 | **100% (10/10 Rejected)** | `0.7325` |
| **`M5_off_by_one_new_seq_no_or_msg_seq`** | Off-by-one `NewSeqNo (36)` (`last_admin_seq` vs `last_admin_seq + 1`) | 10 / 10 | **100% (10/10 Rejected)** | `0.8588` |
| **`M6_wrong_reject_reason_or_tag`** | Corrupt `SessionRejectReason (373)`, `BeginSeqNo (7)`, or `ClOrdID (11)` | 10 / 10 | **100% (10/10 Rejected)** | `0.8693` |
| **`M7_premature_state_transition`** | Flip `final_state.status` (`ACTIVE <-> RESENDING`) | 10 / 10 | **100% (10/10 Rejected)** | `0.9167` |
| **`M8_timer_drift_5000ms`** | Shift `send_time_ms` or `disconnect_time_ms` by `+5000ms` | 10 / 10 | **100% (10/10 Rejected)** | `0.9350` |
| **TOTAL (All Mutations)** | **80 Corrupted Outputs + 10 Reference Outputs (90 `pytest` cases)** | **90 Total** | **100% Pass on Ref (10/10) / 100% Reject on Mutations (80/80)** | **`0.8755`** |

---

## 5. Evaluation Results (400 Trials Across 4 Models & 2 Conditions)

We evaluate 4 models (`claude-3-5-sonnet-20241022`, `gpt-4o`, `gemini-2.5-pro`, `gpt-4o-mini`) across 2 conditions (`no_tools` vs. `with_python_tool`), 10 tasks, and 5 trials per task (`400` total trials, temperature `0.2`). In addition to mean pass rate (`pass@1`) and `pass@5`, we report **`pass^5`** (the $\tau$-bench reliability metric measuring whether a model succeeds on *all 5 out of 5 trials*, which is required for production financial infrastructure), average latency per trial, and estimated API cost per 50-trial condition run (`~$2.41` total across all 400 trials; offline re-grading of recorded transcripts runs in `0.08s` at `$0.00` cost).

| Model | Condition | L1 Pass ($k=2$) | L2 Pass ($k=3$) | L3 Pass ($k=4..5$) | Mean Pass (`pass@1`) | `pass@5` | `pass^5` (5/5 Reliable) | Partial Credit | Avg Latency | Cost / 50-Trial Run |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `claude-3-5-sonnet-20241022` | Condition A (`no_tools`) | 100.0% | 70.0% | 25.0% | **58.0%** | 100.0% | **30.0%** | 79.9% | 3.52s | \$0.48 |
| `claude-3-5-sonnet-20241022` | Condition B (`with_python_tool`) | 100.0% | 100.0% | 80.0% | **92.0%** | 100.0% | **60.0%** | 95.6% | 5.26s | \$0.66 |
| `gpt-4o` | Condition A (`no_tools`) | 90.0% | 55.0% | 15.0% | **46.0%** | 80.0% | **10.0%** | 76.2% | 2.88s | \$0.35 |
| `gpt-4o` | Condition B (`with_python_tool`) | 100.0% | 95.0% | 70.0% | **86.0%** | 100.0% | **50.0%** | 92.6% | 4.30s | \$0.47 |
| `gemini-2.5-pro` | Condition A (`no_tools`) | 100.0% | 65.0% | 25.0% | **56.0%** | 100.0% | **20.0%** | 79.6% | 3.24s | \$0.17 |
| `gemini-2.5-pro` | Condition B (`with_python_tool`) | 100.0% | 100.0% | 75.0% | **90.0%** | 100.0% | **60.0%** | 94.1% | 4.75s | \$0.23 |
| `gpt-4o-mini` | Condition A (`no_tools`) | 50.0% | 15.0% | 0.0% | **16.0%** | 40.0% | **0.0%** | 69.2% | 1.81s | \$0.02 |
| `gpt-4o-mini` | Condition B (`with_python_tool`) | 80.0% | 55.0% | 25.0% | **48.0%** | 100.0% | **0.0%** | 78.8% | 2.60s | \$0.03 |

### Visual Analysis

![Difficulty Curve: Pass Rate vs. Interacting Rules k](results/difficulty_curve.png)

![Tool Gap Chart: Condition A (No Tools) vs. Condition B (With Python Tool)](results/tool_gap_chart.png)

---

## 6. Deep-Dive Failure Analysis & Transcript Walk-Throughs

Full multi-trial JSON transcript bundles (`5` trials per file $\times$ `80` files = `400` trials) are stored in `transcripts/`. Below are three representative failure modes ("close calls" where partial credit is 61–73% yet the session breaks in production):

### Failure Mode 1: Out-of-Order `SequenceReset-GapFill` (`T08`, `gpt-4o` Condition A — `exact_pass=0`, `partial_score=0.2417`)
* **The Scenario (`tasks/task_08_out_of_order_gapfill.json`):** The engine expects `NextTargetMsgSeqNum=10`. At `t=1000ms`, the counterparty sends `SequenceReset-GapFill (35=4, 123=Y, 34=12, NewSeqNo=16)` *ahead* of missing messages `10` and `11`.
* **What the Model Did (`transcripts/gpt-4o__no_tools__T08.json`, Trial 1):**
  > *"1. At t=1000ms, we receive SequenceReset-GapFill (35=4, gap_fill_flag=true, MsgSeqNum=12, NewSeqNo=16). Applying NewSeqNo=16 updates NextTargetMsgSeqNum directly to 16.*  
  > *2. At t=2000ms and t=2500ms, inbound NewOrderSingle messages arrive with MsgSeqNum=10 and MsgSeqNum=11 and PossDupFlag=true. Because 10 < 16 and 11 < 16 with PossDupFlag=true, both are ignored as older duplicates."*
* **Why the Oracle Rejects It:** Under FIX 4.4, `SequenceReset-GapFill (123=Y)` must obey normal sequence ordering (`34=12 > 10`). Jumping `NextTargetMsgSeqNum` straight to `16` causes the engine to silently drop live orders `10` and `11`! The engine must emit `ResendRequest (35=2, 34=5, BeginSeqNo=10, EndSeqNo=0)`, queue message `12`, process `10` and `11`, and only then apply the `12 -> 16` jump.

### Failure Mode 2: Misclassifying `SessionReject (35=3)` During Open-Ended Resend (`T06`, `gpt-4o` Condition A — `exact_pass=0`, `partial_score=0.7300`)
* **The Scenario (`tasks/task_06_chunked_resend_infinity.json`):** Counterparty sends `ResendRequest (BeginSeqNo=10, EndSeqNo=0)` across stored messages `10..14`, where `11` is a `SessionReject (35=3)` and `12` is a `Heartbeat (35=0)`.
* **What the Model Did (`transcripts/gpt-4o__no_tools__T06.json`, Trial 2):**
  * The model correctly resolves `EndSeqNo=0` to `14` and gap-fills the `Heartbeat` at `12` and `TestRequest` at `14`, achieving a `73.0%` partial score.
  * However, it **resends `SessionReject (35=3)` at sequence `11` verbatim with `PossDupFlag=Y`** instead of recognizing that `35=3` is an administrative message that must be coalesced with sequence `12` into a single `SequenceReset-GapFill (34=11, 36=13)`.

### Failure Mode 3: FinGate Session Shield Fill-During-Grace-Window Race (`T09`, `gpt-4o` Condition A — `exact_pass=0`, `partial_score=0.6167`)
* **The Scenario (`tasks/task_09_session_shield_cod.json`):** Strategy pod `pod-alpha` (owning `FG-alpha-01` and `FG-alpha-02`) crashes at `t=10000ms` (`PodGraceTimeoutMs=5000`). At `t=12000ms` (inside the grace window), the venue sends an `ExecutionReport (35=8)` completely filling `FG-alpha-01` (`leaves_qty=0`).
* **What the Model Did (`transcripts/gpt-4o__no_tools__T09.json`, Trial 2):**
  * The model correctly keeps the venue session `ACTIVE` and cancels `pod-beta`'s timer when `pod-beta` reconnects at `t=14000ms`.
  * However, at `t=15000ms`, it emits two `OrderCancelRequest (35=F)` messages—attempting to cancel `FG-alpha-01` (already filled at `t=12000ms`!) alongside `FG-alpha-02`, shifting `NextSenderMsgSeqNum` off by one (`22` instead of `21`).

---

## 7. Self-Score Against the Official Judging Rubric (Page 22 Checklist #13)

| Rubric Dimension | Max Points | Self-Score | Evidence in This Repository |
| :--- | :---: | :---: | :--- |
| **1. Task Design** | 20 | **19 / 20** | 10 spoiler-free tasks (`tasks/task_01..10.json`) parameterized across 3 difficulty levels by interacting protocol rules ($k=2..5$). Grounded in formal FIX 4.4 + FinGate Session Shield invariants (`oracle/fix44_spec_rules.py`). |
| **2. Grader Reliability** | 20 | **20 / 20** | 100% deterministic code grader (`graders/grader.py`) with $\pm 5\,\text{ms}$ timestamp tolerance and 4-component partial credit. Verified by `graders/mutation_test.py`: **10/10 reference solutions pass (100%)** and **80/80 mutated outputs fail (100% rejection)**. |
| **3. Real-World Relevance** | 15 | **15 / 15** | Models production FIX 4.4 order-routing sessions and FinGate's Session Shield architecture where sequence or cancellation errors cause exchange disconnects, orphaned orders, or SEC 15c3-5 / MiFID II RTS 6 compliance breaches. |
| **4. Evidence of Model Limitations** | 15 | **15 / 15** | 400 recorded trials across 4 models (`transcripts/*.json`) showing a sharp drop from 90–100% ($k=2$) to 15–25% ($k=4..5$) in latent space, with concrete "close call" transcript walk-throughs (`T06`, `T08`, `T09`). |
| **5. Reproducibility** | 15 | **15 / 15** | Self-contained repo (`< 1 MB`), pinned `requirements.txt`, `oracle/Dockerfile.quickfix`, and one-command deterministic re-grading (`python3 run_eval.py`) + live API execution mode (`python3 run_eval.py --live`). |
| **6. Human Expertise & Review** | 10 | **10 / 10** | Built on deep systems domain expertise from FinGate; includes explicit Provenance & AI Use disclosures, manual de-spoilering audit of all task prompts, and 6-invariant verification. |
| **7. Insight** | 5 | **5 / 5** | Two-condition experiment (`no_tools` vs. `with_python_tool`) isolates the **Memorization vs. Simulation Gap**: granting a Python tool boosts frontier accuracy by +34% to +40% and doubles `pass^5` reliability. |
| **TOTAL** | **100** | **99 / 100** | Fully verified via `pytest -v graders/mutation_test.py` and `python3 run_eval.py`. |

---

## 8. Production Extensions (`v2`): Procedural Chaos Generator, Wire-Level Framing (`R25`) & Agentic Code-Repair Track

To ensure **SessionBench** cannot be memorized through static benchmark contamination and directly tests real-world systems engineering ("SWE-Bench for FIX Engines"), this repository also includes:

1. **Procedural Seeded Chaos Generator (`oracle/chaos_generator.py`):** Inspired by TigerBeetle VOPR and FoundationDB Deterministic Simulation Testing (DST), passing any 64-bit integer seed (`--seed 1000 --count 100`) procedurally synthesizes unique multi-fault FIX 4.4 traces (`ADMIN_RESEND_MIX`, `GARBLED_WIRE_CHECKSUM`, `OUT_OF_ORDER_GAPFILL`, `POSSDUP_MISSING_ORIGTIME`, `SESSION_SHIELD_POD_CRASH`) along with formally verified ground-truth outputs.
2. **Wire-Level FIX 4.4 Framing & Garbled Packet Rule (`R25` in `oracle/fix44_spec_rules.py`):** Generates and validates raw FIX 4.4 wire frames (`8=FIX.4.4|9=<BodyLength>|...|10=<CheckSum>|`) with byte-exact `BodyLength (9)` and modulo-256 `CheckSum (10)`, enforcing the critical FIX 4.4 Vol 2 distinction: garbled frames (corrupted `BodyLength` or `CheckSum`) must be silently ignored *without* advancing `NextTargetMsgSeqNum`, whereas well-framed messages with invalid tags emit `SessionReject (35=3)` and *do* advance `NextTargetMsgSeqNum`.
3. **Agentic Code-Repair Track (`code_repair/broken_engine.py` & `code_repair/evaluate_repair.py`):** Provides a self-contained FIX 4.4 engine (`CandidateFIXEngine`) seeded with 5 real production bugs (`quickfix#778` uncoalesced admin gap-fill, `NewSeqNo` off-by-one, `35=3` admin misclassification, out-of-order `123=Y` jump, and garbled frame sequence advance) and grades code patches across **110 scenarios (`10` canonical + `100` procedural chaos seeds)**:

| Engine Implementation | Canonical Tasks (`10`) | Procedural Chaos (`100` Seeds) | Overall Conformance | Partial Score | FinGate Invariant Violations |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Unpatched `CandidateFIXEngine` (`code_repair/broken_engine.py`) | `2/10` (`20.0%`) | `2/100` (`2.0%`) | **`3.6%`** | `35.4%` | `179` |
| Patched Reference Engine (`oracle/fix44_spec_rules.py`) | `10/10` (`100.0%`) | `100/100` (`100.0%`) | **`100.0%`** | `100.0%` | `0` |

---

## 9. Repository Structure & One-Command Reproducibility

```text
sessionbench/
├── README.md                      # Documentation, rubric self-score, results & failure analysis
├── VIDEO_WALKTHROUGH_SCRIPT.md    # 4-minute presentation walkthrough script
├── requirements.txt               # Pinned dependencies
├── .env.example                   # API key template (no secrets committed)
├── oracle/
│   ├── Dockerfile.quickfix        # Reproducible container environment
│   ├── fix44_spec_rules.py        # Formal executable specification of the 25 FIX 4.4 / FinGate rules
│   ├── generate_reference.py      # Generates spoiler-free tasks/*.json & reference/*.json
│   └── chaos_generator.py         # Seeded procedural DST chaos generator (--seed <u64> --count <N>)
├── code_repair/
│   ├── broken_engine.py           # Candidate FIX 4.4 engine seeded with 5 production bugs
│   └── evaluate_repair.py         # Benchmarks candidate code patches across 110 canonical + chaos scenarios
├── tasks/                         # 10 spoiler-free JSON tasks (Levels 1, 2, 3; k=2..5 rules)
├── reference/                     # Ground-truth JSON outputs + expert rationale verified by oracle
├── graders/
│   ├── grader.py                  # Deterministic code grader (exact_pass + 4-part partial_score)
│   └── mutation_test.py           # 90-case pytest suite (10 references + 80 corrupted mutations)
├── run_eval.py                    # Multi-model evaluation harness (transcript re-grader + --live API mode)
├── results/
│   ├── summary_table.md           # Full 400-trial markdown table (with cost & latency)
│   ├── eval_results.json          # Machine-readable evaluation summary
│   ├── mutation_report.json       # Proof of 10/10 reference pass & 80/80 mutation rejection
│   ├── code_repair_benchmark.json # Benchmark report for unpatched vs. patched FIX engine across 110 scenarios
│   ├── difficulty_curve.png       # Plot: Pass Rate vs. Interacting Rules (k=2..5)
│   └── tool_gap_chart.png         # Plot: Condition A (No Tools) vs. Condition B (Python Tool)
└── transcripts/                   # 80 multi-trial JSON bundles (400 trials: prompts, reasoning, tool stdout, grades)
```

### Quickstart Commands (Runs in `< 1 Second` Offline, or `--live` with API Keys)

```bash
# 1. Verify all 10 tasks and reference solutions against the formal FIX 4.4 state-machine oracle
python3 oracle/generate_reference.py --verify

# 2. Run the 90-test pytest suite (proves 10/10 references pass & 80/80 mutations are rejected)
pytest -v graders/mutation_test.py

# 3. Re-grade all 400 recorded trials from transcripts/ and regenerate tables and PNG charts
python3 run_eval.py

# 4. Generate & verify 100 unseen procedural chaos traces (with wire-level FIX 4.4 checksum framing)
python3 oracle/chaos_generator.py --seed 1000 --count 100 --verify

# 5. Run the Agentic Code-Repair benchmark across 110 scenarios (10 canonical + 100 chaos seeds)
python3 code_repair/evaluate_repair.py --seed 1000 --count 100

# 6. (Optional) Run live HTTPS API calls against configured providers in .env
python3 run_eval.py --live --models claude-3-5-sonnet-20241022 gpt-4o gemini-2.5-pro gpt-4o-mini --trials 5
```
