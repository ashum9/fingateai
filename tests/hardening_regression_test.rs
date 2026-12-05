//! Comprehensive Regression Suite for FinGate Core Engine Hardening (Phases 1, 2, and 3).
//!
//! Covers every audit finding fixed across:
//! - Phase 1: OMS FSM index leaks, Risk multi-order STP / zero-qty / price-improvement / 2-gen ClOrdID,
//!   Portfolio Greeks House Margin Group + SIMD SPAN saturation, UnifiedSingularityEngine BAR0 / rollback /
//!   live SPAN DSL / FlightRecorder event codes / WAL backpressure, FIX checksum "256" + decimal e4,
//!   Direct-IO 4KB aligned WAL + clean zero-pad recovery, and Quorum concurrent CAS disarm.
//! - Phase 2: Full end-to-end live `SingularityGatewayServer` (`VenueTcp` + `LiveVenueTwinServer` +
//!   `FastDropCopyReconciler` + HTTP Admin Control Plane + Policy Hot-Swap + Live 6-Layer Kill Switch +
//!   3-of-5 Shamir Disarm + FGSHM001 & FGSHM002).
//! - Phase 3: Full-field perfectly-hiding Oblivious Vault + SHA-256 binding defeating `B^{-1}` forgery,
//!   FGSHM002 reconnect resume + C-ABI `fingate_stamped_shm_*`, UDP VSR commit-after-quorum +
//!   PrepareOk deduplication + DoViewChange log-suffix sync, and Testnet Bridge curl stdin secret hygiene.

use std::collections::HashMap;
use std::ffi::CString;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use traffic_gateway::admin::control::ControlPlaneState;
use traffic_gateway::admin::start_admin_server;
use traffic_gateway::config::GatewayConfig;
use traffic_gateway::ffi::{
    fingate_stamped_shm_close, fingate_stamped_shm_open, fingate_stamped_shm_poll_verdict,
    fingate_stamped_shm_submit_order,
};
use traffic_gateway::fix::wire::{FixFrameBuilder, FixTcpDefragmenter, FixWireView};
use traffic_gateway::frontier::flight_recorder::{
    BlackBoxFlightRecorder, EVENT_RISK_PASS, EVENT_RISK_REJECT,
};
use traffic_gateway::horizon::oblivious_vault::{
    ObliviousTelemetryVault, LATTICE_A, LATTICE_B,
};
use traffic_gateway::horizon::relativistic_guard::HybridLogicalClock;
use traffic_gateway::horizon::threshold_quorum::{
    mod_add, mod_inv, mod_mul, mod_sub, QuorumAuthError, ThresholdQuorumGuard,
};
use traffic_gateway::ipc::shm_channel::{
    FastStampedShmChannel, MappedShmChannel, ShmOrderVerdict, VERDICT_APPROVED, VERDICT_FILLED,
};
use traffic_gateway::metrics::Metrics;
use traffic_gateway::oms::order_fsm::{OrderLifecycleFsm, OrderState};
use traffic_gateway::protocol::{normalize_fix_view, NormalizedOrderEvent, SIDE_BUY, SIDE_SELL};
use traffic_gateway::risk::engine::{
    AccountRiskConfig, InstrumentRiskConfig, PreTradeRiskEngine, RiskRejectionReason,
};
use traffic_gateway::risk::portfolio_greeks::{
    ContractGreeks, PortfolioGreekLimits, PortfolioGreeksEngine, SpanRiskArray,
};
use traffic_gateway::shield::ingress::{
    SingularityExecutionMode, SingularityGatewayServer, SingularityServerOptions,
};
use traffic_gateway::shield::vsr_consensus::{VsrError, VsrLogEntry};
use traffic_gateway::shield::vsr_net::{
    VsrNetCluster, VsrWireDatagram, VSR_MSG_PREPARE, VSR_MSG_PREPARE_OK, VSR_WIRE_SIZE,
};
use traffic_gateway::singularity::{
    SingularityConfig, SingularityRejectReason, UnifiedSingularityEngine,
};
use traffic_gateway::uplink::testnet_bridge::build_curl_stdin_config;
use traffic_gateway::uplink::LiveVenueTwinServer;
use traffic_gateway::wal::io_uring_wal::DirectIoBatchWalWriter;
use traffic_gateway::wal::mmap_replay::MmapWalReplayer;
use traffic_gateway::wal::{SyncMode, WriteAheadLog};

fn unique_tmp(name: &str) -> std::path::PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("fingate_reg_{}_{}_{}", name, std::process::id(), ts))
}

// =============================================================================
// Phase 1 Regression Tests
// =============================================================================

#[test]
fn test_phase1_oms_fsm_35g_replace_cancel_reject_and_reclaim_index_integrity() {
    let mut fsm = OrderLifecycleFsm::with_capacity(16);

    // 1. Replace ack removes superseded old ClOrdID from id_index
    fsm.submit_new(100, 0, 1, true, 50, 1000).unwrap();
    fsm.request_replace(100, 101, 75, 1005).unwrap();
    fsm.on_replace_ack(101).unwrap();
    assert!(fsm.get(100).is_none(), "superseded active key must be purged");
    assert!(fsm.get(101).is_some());
    fsm.verify_invariants().unwrap();

    // 2. CancelReject (35=9) purges rejected pending ClOrdID from id_index
    fsm.request_replace(101, 102, 90, 1010).unwrap();
    fsm.on_cancel_reject(101).unwrap();
    assert!(fsm.get(102).is_none(), "rejected pending key must be purged");
    assert!(fsm.get(101).is_some());
    fsm.verify_invariants().unwrap();

    // 3. Concurrent fill race-completion (size-DOWN replace 75 -> 60 filled for full 75) absorbs late ReplaceAck & reclaim purges BOTH keys
    fsm.request_replace(101, 103, 60, 1015).unwrap();
    let tr_fill = fsm.on_fill(101, 75).unwrap();
    assert_eq!(tr_fill.state, OrderState::Filled);
    let tr_late = fsm.on_replace_ack(103).unwrap();
    assert!(tr_late.race_absorbed);
    assert!(fsm.reclaim_terminal(101));
    assert!(fsm.get(101).is_none());
    assert!(fsm.get(103).is_none());
    fsm.verify_invariants().unwrap();

    // 4. 5,000-cycle slot recycling in tiny 16-slot table with 35=G races & cancels: zero leaks!
    let mut next_id = 1_000u64;
    for cycle in 0..5_000u64 {
        let orig = next_id;
        next_id += 1;
        fsm.submit_new(orig, 0, 1, true, 10, 500).unwrap();
        match cycle % 3 {
            0 => {
                let rep = next_id;
                next_id += 1;
                fsm.request_replace(orig, rep, 15, 505).unwrap();
                fsm.on_replace_ack(rep).unwrap();
                fsm.on_fill(rep, 15).unwrap();
                assert!(fsm.reclaim_terminal(rep));
            }
            1 => {
                let rep = next_id;
                next_id += 1;
                fsm.request_replace(orig, rep, 20, 510).unwrap();
                fsm.on_cancel_reject(orig).unwrap();
                fsm.request_cancel(orig).unwrap();
                fsm.on_cancel_ack(orig).unwrap();
                assert!(fsm.reclaim_terminal(orig));
            }
            _ => {
                let rep = next_id;
                next_id += 1;
                fsm.request_replace(orig, rep, 8, 520).unwrap();
                fsm.on_fill(orig, 10).unwrap();
                assert!(fsm.reclaim_terminal(orig));
            }
        }
        if cycle % 250 == 0 {
            fsm.verify_invariants().unwrap();
        }
    }
    fsm.verify_invariants().unwrap();
    assert_eq!(fsm.total_reserved_exposure_qty(), 0);
}

#[test]
fn test_phase1_risk_engine_zero_qty_multi_stp_price_improvement_and_2gen_clordid() {
    let mut risk = PreTradeRiskEngine::new();
    let acc = risk.register_account(AccountRiskConfig {
        account_id: "DESK-A".to_string(),
        trading_group_id: 7,
        gross_credit_limit: 100_000_000,
        gcra_tau_ns: 0,
        gcra_burst_limit_ns: 1_000_000_000,
    });
    risk.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 10_000,
            max_order_notional: 50_000_000,
            price_collar_bps: 1_000,
            reference_price: 100,
        },
    );

    // 1. Zero quantity must be rejected
    assert_eq!(
        risk.check_order_slot(acc, 1, 1, true, 100, 0, 1_000),
        Err(RiskRejectionReason::ZeroQuantity)
    );

    // 2. Multi-order STP: Bid #1 @ 100, Bid #2 @ 101; cancel Bid #2 -> Sell @ 100 MUST still block!
    risk.check_order_slot(acc, 10, 1, true, 100, 5, 2_000).unwrap();
    risk.check_order_slot(acc, 11, 1, true, 101, 5, 3_000).unwrap();
    risk.on_execution_report_slot(acc, 1, 11, 5, 101, true); // cancel/complete Bid #2 @ 101

    assert!(
        matches!(
            risk.check_order_slot(acc, 12, 1, false, 100, 5, 4_000),
            Err(RiskRejectionReason::SelfTradeDetected { .. })
        ),
        "Sell @ 100 must still cross surviving resting Bid #1 @ 100!"
    );

    // 3. Price-improvement fill releases original limit notional & updates net_position
    risk.on_execution_report_slot_with_side(acc, 1, 10, true, 5, 100, true);
    let st = risk.account_state(acc).unwrap();
    assert_eq!(st.net_position.load(Ordering::Relaxed), 5);
    assert_eq!(st.open_working_notional.load(Ordering::Relaxed), 0);

    // Now that both bids are cleared, Sell @ 100 succeeds!
    risk.check_order_slot(acc, 13, 1, false, 100, 5, 5_000).unwrap();
    risk.on_execution_report_slot_with_side(acc, 1, 13, false, 5, 100, true);
    assert_eq!(risk.account_state(acc).unwrap().net_position.load(Ordering::Relaxed), 0);

    // 4. 2-generation ClOrdID deduplication across generation swap (> 98,304 inserts)
    let sentinel_id = 999_999u64;
    for i in 100..98_400u64 {
        let id = if i == 98_300 { sentinel_id } else { i + 10_000 };
        risk.check_order_slot(acc, id, 1, true, 100, 1, 10_000 + i).unwrap();
        risk.on_execution_report_slot_with_side(acc, 1, id, true, 1, 100, true);
    }
    assert_eq!(
        risk.check_order_slot(acc, sentinel_id, 1, true, 100, 1, 9_999_999),
        Err(RiskRejectionReason::DuplicateClOrdId)
    );
}

#[test]
fn test_phase1_portfolio_greeks_house_group_and_simd_span_saturation() {
    let mut pg = PortfolioGreeksEngine::new(4, 2, 4);
    let acct_lim = PortfolioGreekLimits {
        max_abs_delta_e4: 100_000, // 10.0 delta per account
        max_abs_gamma_e4: 100_000,
        max_abs_vega_e4: 100_000,
        max_span_loss: 100_000,
    };
    let house_lim = PortfolioGreekLimits {
        max_abs_delta_e4: 120_000, // 12.0 delta firm-wide across BOTH accounts!
        max_abs_gamma_e4: 100_000,
        max_abs_vega_e4: 100_000,
        max_span_loss: 100_000,
    };
    pg.configure_account(0, 0, acct_lim);
    pg.configure_account(1, 0, acct_lim);
    pg.configure_house_group(0, house_lim);
    pg.set_contract_greeks(
        1,
        ContractGreeks {
            delta_e4: 10_000, // 1.0 delta/contract
            gamma_e4: 0,
            vega_e4: 0,
            theta_e4: 0,
            span: SpanRiskArray { scenarios: [-100; 16] },
        },
    );

    // Account 0 reserves 8 contracts (8.0 delta <= 10.0 acct, <= 12.0 house) -> OK
    pg.check_and_reserve_working_order(0, 1, true, 8).unwrap();
    // Account 1 tries 6 contracts (6.0 delta <= 10.0 acct, but 8+6=14.0 > 12.0 house!) -> REJECTED
    assert!(pg.check_and_reserve_working_order(1, 1, true, 6).is_err());
    // Cancel Account 0's working order -> Account 1 can now reserve 6 contracts!
    pg.on_working_order_cancel(0, 1, true, 8);
    pg.check_and_reserve_working_order(1, 1, true, 6).unwrap();

    // Extreme i32 SPAN saturation check (must NEVER wrap negative + negative to positive!)
    let mut pg_sat = PortfolioGreeksEngine::new(2, 2, 4);
    let big_lim = PortfolioGreekLimits {
        max_abs_delta_e4: i64::MAX / 4,
        max_abs_gamma_e4: i64::MAX / 4,
        max_abs_vega_e4: i64::MAX / 4,
        max_span_loss: 2_000_000_000,
    };
    pg_sat.configure_account(0, 0, big_lim);
    pg_sat.configure_house_group(0, big_lim);
    pg_sat.set_contract_greeks(
        1,
        ContractGreeks {
            delta_e4: 1,
            gamma_e4: 0,
            vega_e4: 0,
            theta_e4: 0,
            span: SpanRiskArray {
                scenarios: [-1_500_000_000; 16],
            },
        },
    );
    pg_sat.check_and_reserve_working_order(0, 1, true, 1).unwrap();
    pg_sat.on_working_order_fill(0, 1, true, 1);
    // Second contract pushes worst SPAN to -3_000_000_000 -> saturates to i32::MIN (< -2_000_000_000) -> MUST REJECT!
    assert!(pg_sat.check_and_reserve_working_order(0, 1, true, 1).is_err());
}

#[test]
fn test_phase1_singularity_bar0_rollback_span_dsl_flight_codes_and_wal_backpressure() {
    let wal_p = unique_tmp("sing_wal");
    let bb_p = unique_tmp("sing_bb");
    let mut cfg = SingularityConfig::default_for_paths(&wal_p, &bb_p, 0xCAFE_1234, "");
    // Give tight margin so qty=100 working buy (-40,000 SPAN corner) breaches Stage 9 ShadowFork after passing Stage 8!
    cfg.available_margin_usd = 10_000;
    let (mut engine, _) = UnifiedSingularityEngine::initialize_with_config(cfg).unwrap();

    // 1. Verify BAR0 initial collar & GCRA were NOT swapped
    let bar0_snap = engine.bar0_regs.read_snapshot();
    assert_eq!(bar0_snap.price_collar_min, 40_000);
    assert_eq!(bar0_snap.price_collar_max, 80_000);
    assert_eq!(bar0_snap.gcra_max_ops_window, 10_000);
    assert_eq!(bar0_snap.gcra_window_cycles, 1_000_000);

    // 2. Trigger Stage 9 FlashCrashShadowForkBreach & verify atomic Stage 8 rollback!
    let huge_ord = NormalizedOrderEvent {
        cl_ord_id_hash: 5001,
        price_ticks: 58_000,
        qty: 100, // notional 5.8M -> 15% flash crash shock loses ~870k > 500k margin!
        account_slot: 0,
        symbol_slot: 1,
        side: SIDE_BUY,
        ..Default::default()
    };
    let dec9 = engine.process_order_inline(
        &huge_ord,
        1_000_000_000,
        1_005_000_000,
        HybridLogicalClock::pack(1_000_000, 1),
        false,
    );
    assert_eq!(dec9.reject_reason, Some(SingularityRejectReason::FlashCrashShadowForkBreach));
    assert_eq!(
        engine.risk_engine.account_state(0).unwrap().open_working_notional.load(Ordering::Relaxed),
        0,
        "Stage 8 risk working notional must be rolled back on Stage 9 rejection"
    );
    assert_eq!(
        engine.portfolio_greeks.account_state(0).unwrap().working_buy_delta_e4,
        0,
        "Stage 8 portfolio Greeks working delta must be rolled back on Stage 9 rejection"
    );

    // 3. Approve a clean small order (qty=1) -> verify live SPAN DSL rule triggers on next order!
    engine.available_margin_usd = 500_000_000_000;
    let small1 = NormalizedOrderEvent {
        cl_ord_id_hash: 5002,
        price_ticks: 58_000,
        qty: 2,
        account_slot: 0,
        symbol_slot: 1,
        side: SIDE_BUY,
        ..Default::default()
    };
    let ok1 = engine.process_order_inline(
        &small1,
        2_000_000_000,
        2_005_000_000,
        HybridLogicalClock::pack(2_000_000, 2),
        false,
    );
    assert!(ok1.approved);
    // Fill small1 so committed SPAN becomes -800 (2 * -400)
    engine.on_order_completed_and_reclaim(5002, 2, 0, 1, true);
    engine.hot_swap_policy_dsl(2, "REJECT 333 IF span < -500").unwrap();
    let small2 = NormalizedOrderEvent {
        cl_ord_id_hash: 5003,
        price_ticks: 58_000,
        qty: 1,
        account_slot: 0,
        symbol_slot: 1,
        side: SIDE_BUY,
        ..Default::default()
    };
    let rej_span = engine.process_order_inline(
        &small2,
        3_000_000_000,
        3_005_000_000,
        HybridLogicalClock::pack(3_000_000, 3),
        false,
    );
    assert_eq!(
        rej_span.reject_reason,
        Some(SingularityRejectReason::NanoPolicyVmRejected(333))
    );

    // 4. Verify Flight Recorder recorded distinct EVENT_RISK_PASS and EVENT_RISK_REJECT codes
    let bb_ro = BlackBoxFlightRecorder::attach(&bb_p).unwrap();
    let total_rec = bb_ro.total_recorded();
    assert!(total_rec >= 3);
    let mut saw_pass = false;
    let mut saw_reject = false;
    for s in 1..=total_rec {
        if let Some(e) = bb_ro.read_seq(s) {
            if e.event_kind == EVENT_RISK_PASS {
                saw_pass = true;
            }
            if e.event_kind == EVENT_RISK_REJECT {
                saw_reject = true;
            }
        }
    }
    assert!(saw_pass, "Flight recorder must log EVENT_RISK_PASS for approved orders");
    assert!(saw_reject, "Flight recorder must log EVENT_RISK_REJECT for rejected orders");

    // 5. Halt WAL worker -> verify Stage 12 returns WalBackpressure and rolls back Stage 8 + Stage 10!
    engine.hot_swap_policy_dsl(3, "").unwrap();
    engine.wal.simulate_worker_halt();
    let small3 = NormalizedOrderEvent {
        cl_ord_id_hash: 5004,
        price_ticks: 58_000,
        qty: 1,
        account_slot: 0,
        symbol_slot: 1,
        side: SIDE_BUY,
        ..Default::default()
    };
    let rej_wal = engine.process_order_inline(
        &small3,
        4_000_000_000,
        4_005_000_000,
        HybridLogicalClock::pack(4_000_000, 4),
        false,
    );
    assert_eq!(rej_wal.reject_reason, Some(SingularityRejectReason::WalBackpressure));
    assert_eq!(
        engine.risk_engine.account_state(0).unwrap().open_working_notional.load(Ordering::Relaxed),
        0
    );
    assert!(engine.order_fsm.get(5004).is_none());

    let _ = engine.wal.shutdown_and_sync();
    let _ = std::fs::remove_file(&wal_p);
    let _ = std::fs::remove_file(&bb_p);
}

#[test]
fn test_phase1_fix_checksum_256_fused_swar_header_and_decimal_price_e4() {
    // 1. Construct a frame whose real checksum is 000, then tamper tag 10 to "256" (which wrapped to 0 as u8!)
    let mut b = FixFrameBuilder::new();
    b.push_str(35, "D")
        .push_str(11, "ORD-DEC-1")
        .push_str(55, "BTC-USDT")
        .push_str(54, "1")
        .push_u64(38, 10)
        .push_str(44, "0.25");
    let valid_frame = b.finish_soh_bytes(false, false);

    // Decimal price parsing via get_fixed_e4 and normalize_fix_view (no truncation to 0!)
    let view = FixWireView::parse_and_validate(&valid_frame).unwrap();
    assert_eq!(view.get_fixed_e4(44), Some(2_500));
    let norm = normalize_fix_view(&view, 0, 1, 0, 1234).unwrap();
    assert_eq!(norm.price_ticks, 2_500);
    let fused = FixWireView::parse_order_fused_swar(&valid_frame).unwrap();
    assert_eq!(fused.price_e4, 2_500);
    assert_eq!(fused.price_whole, 0);

    // Forged "10=256\x01" must be rejected on both parsers
    let mut forged = valid_frame.clone();
    let idx10 = forged.windows(3).rposition(|w| w == b"10=").unwrap();
    forged[idx10 + 3] = b'2';
    forged[idx10 + 4] = b'5';
    forged[idx10 + 5] = b'6';
    assert!(FixWireView::parse_and_validate(&forged).is_err());
    assert!(FixWireView::parse_order_fused_swar(&forged).is_err());

    // Missing "8=FIX." prefix & missing trailing delimiter must be rejected by parse_order_fused_swar
    let bad_prefix = b"9=10\x0135=D\x0111=X\x0154=1\x0138=1\x0144=10\x0110=000\x01";
    assert!(FixWireView::parse_order_fused_swar(bad_prefix).is_err());
    let mut no_trailing_delim = valid_frame.clone();
    no_trailing_delim.pop();
    assert!(FixWireView::parse_order_fused_swar(&no_trailing_delim).is_err());
}

#[test]
fn test_phase1_direct_io_wal_4kb_aligned_flush_and_clean_zero_pad_recovery() {
    let wal_p = unique_tmp("direct_wal_4k");
    let mut writer = DirectIoBatchWalWriter::open(&wal_p, 64 * 1024).unwrap();
    for seq in 1..=25u64 {
        let payload = format!("DIRECT-ORDER-{:04}", seq);
        writer.stage_record(seq, 1_000_000 + seq, 0x01, payload.as_bytes()).unwrap();
    }
    writer.flush_batch(true).unwrap();
    assert!(writer.sector_flushes >= 1);
    drop(writer);
    let file_len = std::fs::metadata(&wal_p).unwrap().len();
    assert_eq!(file_len % 4096, 0, "DirectIoBatchWalWriter must flush in exact 4KB sectors");

    // Both MmapWalReplayer and WriteAheadLog::open must treat clean trailing 4KB zero-pad as valid EOF!
    let replayer = MmapWalReplayer::open(&wal_p).unwrap();
    let rep2 = replayer.replay_zero_copy(true, |_, _| {});
    assert_eq!(rep2.records_verified, 25);
    assert_eq!(rep2.trailing_corrupt_bytes, 0);

    let wal = WriteAheadLog::open(&wal_p, SyncMode::None).unwrap();
    assert_eq!(wal.record_count(), 25);

    let _ = std::fs::remove_file(&wal_p);
}

#[test]
fn test_phase1_quorum_concurrent_disarm_nonce_cas() {
    let (guard, shares) = ThresholdQuorumGuard::provision(0x5555_AAAA_1234, 3, 5, [0x77; 32]);
    let guard = Arc::new(guard);
    guard.trip_emergency_halt_1_of_n();
    let quorum = [shares[0], shares[2], shares[4]];

    let successes = Arc::new(AtomicUsize::new(0));
    let replay_errs = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = guard.clone();
        let ok_cnt = successes.clone();
        let rep_cnt = replay_errs.clone();
        handles.push(std::thread::spawn(move || {
            match g.authorize_disarm_m_of_n(&quorum, 1) {
                Ok(2) => {
                    ok_cnt.fetch_add(1, Ordering::SeqCst);
                }
                Err(QuorumAuthError::ReplayNonceMismatch) => {
                    rep_cnt.fetch_add(1, Ordering::SeqCst);
                }
                other => panic!("unexpected concurrent disarm result: {:?}", other),
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(successes.load(Ordering::SeqCst), 1, "exactly one thread must win nonce=1 CAS");
    assert_eq!(replay_errs.load(Ordering::SeqCst), 7);
    assert_eq!(guard.disarm_nonce.load(Ordering::SeqCst), 2);
}

// =============================================================================
// Phase 2 Live End-to-End Integration Test
// =============================================================================

async fn http_call_chunked(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
    split_body: bool,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let auth_line = match token {
        Some(t) => format!("Authorization: Bearer {}\r\n", t),
        None => String::new(),
    };
    let head = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
        method,
        path,
        auth_line,
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    if split_body && !body.is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !body.is_empty() {
        s.write_all(body.as_bytes()).await.unwrap();
    }
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status: u16 = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

#[tokio::test]
async fn test_phase2_live_singularity_end_to_end_venue_tcp_drop_copy_hotswap_and_killswitch() {
    // 0. Validate new GatewayConfig TOML without dummy listeners for mode = "singularity"
    let toml_cfg = r#"
        [global]
        max_connections = 256
        admin_listen = "127.0.0.1:0"
        mode = "singularity"
        shield_listen = "127.0.0.1:0"

        [singularity]
        execution_mode = "local_sim"
        policy_dsl = "REJECT 101 IF qty > 500"
    "#;
    let parsed_cfg: GatewayConfig = toml::from_str(toml_cfg).unwrap();
    parsed_cfg.validate().unwrap();
    assert!(parsed_cfg.listeners.is_empty());

    // 1. Start real upstream LiveVenueTwinServer (Order Entry + Drop-Copy TCP sockets)
    let venue = LiveVenueTwinServer::start("CME-TWIN").await.unwrap();

    // 2. Start ControlPlaneState with honest runtime initial state -> /readyz MUST start 503!
    let cp = Arc::new(ControlPlaneState::new_for_runtime("super-admin-token", false, 0));
    let cancel = CancellationToken::new();

    // Bind admin listener on ephemeral port
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let admin_addr = probe.local_addr().unwrap();
    drop(probe);
    start_admin_server(
        admin_addr.to_string(),
        Arc::new(Metrics::new()),
        HashMap::<String, Arc<ArcSwap<_>>>::new(),
        HashMap::new(),
        Instant::now(),
        cancel.clone(),
        cp.clone(),
    );
    tokio::time::sleep(Duration::from_millis(25)).await;

    let (ready_pre, _) = http_call_chunked(admin_addr, "GET", "/readyz", None, "", false).await;
    assert_eq!(ready_pre, 503, "/readyz must return 503 before WAL and venue are online");

    // 3. Bind live SingularityGatewayServer in VenueTcp mode + attach FGSHM001 and FGSHM002!
    let wal_p = unique_tmp("e2e_wal");
    let bb_p = unique_tmp("e2e_bb");
    let shm1_p = unique_tmp("e2e_shm1");
    let shm2_p = unique_tmp("e2e_shm2");
    let sing_cfg = SingularityConfig::default_for_paths(&wal_p, &bb_p, 0xCAFE_BEEF_99, "");
    let opts = SingularityServerOptions {
        gateway_prefix: "FG-E2E".to_string(),
        enable_full_crypto_commit: true,
        execution_mode: SingularityExecutionMode::VenueTcp {
            venue_addr: venue.oe_addr,
            drop_copy_addr: Some(venue.drop_copy_addr),
            sender_comp_id: "FINGATE".to_string(),
            target_comp_id: "CME-TWIN".to_string(),
        },
        account_names: vec!["SINGULARITY_DESK".to_string()],
        symbols: vec![("BTC-USDT".to_string(), 1)],
    };
    let server = Arc::new(
        SingularityGatewayServer::bind("127.0.0.1:0", sing_cfg, opts, cp.clone())
            .await
            .unwrap(),
    );
    let shm1 = Arc::new(MappedShmChannel::create(&shm1_p, 1).unwrap());
    let shm2 = Arc::new(FastStampedShmChannel::create(&shm2_p, 2).unwrap());
    server.attach_shm_channel(shm1.clone()).unwrap();
    server.attach_stamped_shm_channel(shm2.clone()).unwrap();

    let srv_run = server.clone();
    tokio::spawn(async move {
        let _ = srv_run.run().await;
    });

    // Now /readyz MUST return 200 OK!
    let (ready_ok, ready_body) = http_call_chunked(admin_addr, "GET", "/readyz", None, "", false).await;
    assert_eq!(ready_ok, 200, "readyz body: {}", ready_body);

    // 4. Send FIX 4.4 Logon (35=A) + NewOrderSingle (35=D) over live TCP -> real upstream venue -> Drop-Copy!
    let mut client = TcpStream::connect(server.local_addr).await.unwrap();
    let mut defrag = FixTcpDefragmenter::new();
    let mut rx_buf = [0u8; 4096];

    let mut logon = FixFrameBuilder::new();
    logon.push_str(35, "A").push_u64(34, 1).push_str(49, "ALPHA-1").push_str(56, "FINGATE");
    client.write_all(&logon.finish_soh_bytes(false, false)).await.unwrap();
    let n = client.read(&mut rx_buf).await.unwrap();
    let frames = defrag.feed(&rx_buf[..n]);
    assert_eq!(FixWireView::parse_and_validate(&frames[0]).unwrap().msg_type(), Some("A"));

    let mut ord = FixFrameBuilder::new();
    ord.push_str(35, "D")
        .push_u64(34, 2)
        .push_str(49, "ALPHA-1")
        .push_str(56, "FINGATE")
        .push_str(1, "SINGULARITY_DESK")
        .push_str(11, "CLI-ORD-1")
        .push_str(55, "BTC-USDT")
        .push_str(54, "1")
        .push_u64(38, 4)
        .push_u64(44, 58_100);
    client.write_all(&ord.finish_soh_bytes(false, false)).await.unwrap();
    let n = client.read(&mut rx_buf).await.unwrap();
    let frames = defrag.feed(&rx_buf[..n]);
    let exec_v = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(exec_v.msg_type(), Some("8"));
    assert_eq!(exec_v.get_str(150), Some("2"), "expected upstream Fill (150=2)");
    assert_eq!(exec_v.get_str(11), Some("CLI-ORD-1"));

    // 5. Send orders over BOTH FGSHM001 & FGSHM002 SHM channels -> real upstream venue fills!
    shm1.pod_try_submit(NormalizedOrderEvent {
        cl_ord_id_hash: 77_001,
        price_ticks: 58_100,
        qty: 2,
        account_slot: 0,
        symbol_slot: 1,
        pod_slot: 1,
        side: SIDE_BUY,
        ..Default::default()
    })
    .unwrap();
    let mut v1 = None;
    for _ in 0..200 {
        if let Some(v) = shm1.pod_try_poll_verdict() {
            v1 = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(v1.expect("FGSHM001 verdict").status, VERDICT_FILLED);

    let mut pod2 = shm2.pod_endpoint();
    assert!(pod2.try_publish_order_in_place(|o| {
        *o = NormalizedOrderEvent {
            cl_ord_id_hash: 77_002,
            price_ticks: 58_150,
            qty: 2,
            account_slot: 0,
            symbol_slot: 1,
            pod_slot: 2,
            side: SIDE_SELL,
            ..Default::default()
        };
    }));
    let mut v2 = None;
    for _ in 0..200 {
        if let Some(v) = pod2.try_poll_verdict_in_place(|x| *x) {
            v2 = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(v2.expect("FGSHM002 verdict").status, VERDICT_FILLED);

    // Confirm real upstream venue executions + out-of-band Drop-Copy reconciliation!
    for _ in 0..50 {
        if server.drop_copy_matched_count.load(Ordering::Relaxed) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(venue.total_orders_executed.load(Ordering::Relaxed), 3);
    assert!(server.drop_copy_matched_count.load(Ordering::Relaxed) >= 3);

    // Verify live HTTP telemetry endpoints reflect real Singularity data
    let (st_code, st_body) =
        http_call_chunked(admin_addr, "GET", "/api/v1/singularity/status", None, "", false).await;
    assert_eq!(st_code, 200);
    assert!(st_body.contains("active_policy_id"));
    let (tel_code, tel_body) =
        http_call_chunked(admin_addr, "GET", "/api/v1/telemetry/stages", None, "", false).await;
    assert_eq!(tel_code, 200);
    assert!(tel_body.contains("Venue Uplink"));
    let (hr_code, _) =
        http_call_chunked(admin_addr, "GET", "/api/v1/risk/headroom", None, "", false).await;
    assert_eq!(hr_code, 200);

    // 6. Hot-swap NanoPolicyVm bytecode via chunked HTTP POST /api/v1/policy/compile!
    let (pol_code, pol_body) = http_call_chunked(
        admin_addr,
        "POST",
        "/api/v1/policy/compile",
        Some("super-admin-token"),
        "REJECT 404 IF qty > 5",
        true, // split header & body across TCP frames to exercise Content-Length reader!
    )
    .await;
    assert_eq!(pol_code, 200, "policy compile response: {}", pol_body);
    tokio::time::sleep(Duration::from_millis(15)).await;

    let mut blocked_ord = FixFrameBuilder::new();
    blocked_ord
        .push_str(35, "D")
        .push_u64(34, 3)
        .push_str(49, "ALPHA-1")
        .push_str(56, "FINGATE")
        .push_str(1, "SINGULARITY_DESK")
        .push_str(11, "CLI-ORD-BIG")
        .push_str(55, "BTC-USDT")
        .push_str(54, "1")
        .push_u64(38, 10) // > 5 -> MUST be blocked by hot-swapped Policy VM!
        .push_u64(44, 58_100);
    client.write_all(&blocked_ord.finish_soh_bytes(false, false)).await.unwrap();
    let n = client.read(&mut rx_buf).await.unwrap();
    let frames = defrag.feed(&rx_buf[..n]);
    let rej_v = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(rej_v.get_str(39), Some("8"));
    assert_eq!(rej_v.get_str(103), Some("404"));
    assert_eq!(rej_v.get_str(58), Some("NanoPolicyVmRejected"));

    // 7. Trip Kill Switch via HTTP -> verify real 35=q + 35=5 on venue wire, socket drop, and /readyz 503!
    let (ks_code, _) = http_call_chunked(
        admin_addr,
        "POST",
        "/api/v1/killswitch/trip",
        Some("super-admin-token"),
        "Emergency drill",
        true,
    )
    .await;
    assert_eq!(ks_code, 200);

    for _ in 0..50 {
        if server.kill_switch_live_executions.load(Ordering::SeqCst) >= 1
            && venue.active_oe_connections.load(Ordering::SeqCst) == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(server.kill_switch_live_executions.load(Ordering::SeqCst), 1);
    assert!(
        venue.total_cancels_executed.load(Ordering::Relaxed) >= 1,
        "LiveVenueTwinServer must receive real FIX 35=q mass cancel frame!"
    );
    assert!(
        venue.total_logouts_received.load(Ordering::Relaxed) >= 1,
        "LiveVenueTwinServer must receive real FIX 35=5 logout frame!"
    );
    assert_eq!(venue.active_oe_connections.load(Ordering::SeqCst), 0);

    let (ready_after_ks, _) =
        http_call_chunked(admin_addr, "GET", "/readyz", None, "", false).await;
    assert_eq!(ready_after_ks, 503);

    // Subsequent order MUST be blocked at Stage 3 (KillSwitchActive)
    let mut post_ks = FixFrameBuilder::new();
    post_ks
        .push_str(35, "D")
        .push_u64(34, 4)
        .push_str(49, "ALPHA-1")
        .push_str(56, "FINGATE")
        .push_str(11, "CLI-ORD-KS")
        .push_str(55, "BTC-USDT")
        .push_str(54, "1")
        .push_u64(38, 1)
        .push_u64(44, 58_100);
    client.write_all(&post_ks.finish_soh_bytes(false, false)).await.unwrap();
    let n = client.read(&mut rx_buf).await.unwrap();
    let frames = defrag.feed(&rx_buf[..n]);
    let ks_rej = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(ks_rej.get_str(58), Some("KillSwitchActive"));

    // 8. Plain /killswitch/reset MUST be forbidden when QuorumGuard is attached; 2-of-5 rejected; 3-of-5 succeeds!
    let (rst_code, _) = http_call_chunked(
        admin_addr,
        "POST",
        "/api/v1/killswitch/reset",
        Some("super-admin-token"),
        "",
        false,
    )
    .await;
    assert_eq!(rst_code, 403);

    let s = &server.quorum_shares;
    let bad_2_of_5 = serde_json::json!({
        "nonce": 1,
        "shares": [
            {"custodian_id": s[0].custodian_id, "y_value": s[0].y_value},
            {"custodian_id": s[1].custodian_id, "y_value": s[1].y_value}
        ]
    })
    .to_string();
    let (d2_code, _) = http_call_chunked(
        admin_addr,
        "POST",
        "/api/v1/killswitch/disarm",
        Some("super-admin-token"),
        &bad_2_of_5,
        true,
    )
    .await;
    assert_eq!(d2_code, 403);

    let good_3_of_5 = serde_json::json!({
        "nonce": 1,
        "shares": [
            {"custodian_id": s[0].custodian_id, "y_value": s[0].y_value},
            {"custodian_id": s[2].custodian_id, "y_value": s[2].y_value},
            {"custodian_id": s[4].custodian_id, "y_value": s[4].y_value}
        ]
    })
    .to_string();
    let (d3_code, d3_body) = http_call_chunked(
        admin_addr,
        "POST",
        "/api/v1/killswitch/disarm",
        Some("super-admin-token"),
        &good_3_of_5,
        true,
    )
    .await;
    assert_eq!(d3_code, 200, "disarm body: {}", d3_body);
    assert!(d3_body.contains("QUORUM_KILL_SWITCH_DISARMED"));
    assert!(!cp.kill_switch_active.load(Ordering::SeqCst));

    server.shutdown();
    venue.shutdown();
    cancel.cancel();
    let _ = std::fs::remove_file(&wal_p);
    let _ = std::fs::remove_file(&bb_p);
    let _ = std::fs::remove_file(&shm1_p);
    let _ = std::fs::remove_file(&shm2_p);
}

// =============================================================================
// Phase 3 Regression Tests
// =============================================================================

/// Solve 4x4 linear system `M * x = rhs (mod MERSENNE_P61)` via exact Gaussian elimination.
fn solve_4x4_mod_p61(mut m: [[u64; 4]; 4], mut rhs: [u64; 4]) -> Option<[u64; 4]> {
    for col in 0..4 {
        let pivot = (col..4).find(|&r| m[r][col] != 0)?;
        m.swap(col, pivot);
        rhs.swap(col, pivot);
        let inv = mod_inv(m[col][col]);
        for c in col..4 {
            m[col][c] = mod_mul(m[col][c], inv);
        }
        rhs[col] = mod_mul(rhs[col], inv);
        for r in 0..4 {
            if r != col && m[r][col] != 0 {
                let factor = m[r][col];
                for c in col..4 {
                    m[r][c] = mod_sub(m[r][c], mod_mul(factor, m[col][c]));
                }
                rhs[r] = mod_sub(rhs[r], mod_mul(factor, rhs[col]));
            }
        }
    }
    Some(rhs)
}

#[test]
fn test_phase3_oblivious_vault_perfect_hiding_and_sha256_binding_defeats_b_inverse_forgery() {
    // 1. Prove LATTICE_B is full-rank mod (2^61 - 1) -> full-field r yields PERFECT information-theoretic hiding!
    let delta_r = solve_4x4_mod_p61(LATTICE_B, LATTICE_A)
        .expect("LATTICE_B must be invertible mod 2^61-1 for perfect hiding");

    let mut vault = ObliviousTelemetryVault::new(0xDEAD_BEEF_4242);
    let mut public_sum = traffic_gateway::horizon::oblivious_vault::LatticeHomomorphicCommitment::default();
    for i in 0..128u64 {
        let c = vault.commit_hidden_order_lattice(50_000 + i * 100);
        public_sum = public_sum.homomorphic_add(c);
    }
    assert_eq!(vault.sealed_batches_count, 2);

    // 2. Verify full-field blinding values actually span high bits (no longer 20-bit LLL-vulnerable!)
    assert!(
        vault.lattice_blinding_sum.iter().any(|&b| b > (1u64 << 40)),
        "blinding vector must span full F_p field (not 20-bit short vector!)"
    );

    // 3. Construct an exact B^{-1} linear equivocation forgery:
    //    V' = V - 1, R' = R + B^{-1} * A (mod p)  ==>  A*V' + B*R' == A*V + B*R == public_sum!
    let forged_v = vault.lattice_exposure_sum - 1;
    let forged_r = [
        mod_add(vault.lattice_blinding_sum[0], delta_r[0]),
        mod_add(vault.lattice_blinding_sum[1], delta_r[1]),
        mod_add(vault.lattice_blinding_sum[2], delta_r[2]),
        mod_add(vault.lattice_blinding_sum[3], delta_r[3]),
    ];
    let recomputed = traffic_gateway::horizon::oblivious_vault::LatticeHomomorphicCommitment::commit(
        forged_v, forged_r,
    );
    assert_eq!(
        recomputed, public_sum,
        "sanity check: linear B^-1 forgery satisfies raw linear equation"
    );

    // 4. SHA-256 BatchBindingSeal MUST REJECT the B^{-1} forgery while accepting authentic (V, R)!
    let seal = vault.seal_cumulative_audit();
    assert!(ObliviousTelemetryVault::verify_sealed_batch_audit(
        &seal,
        public_sum,
        vault.lattice_exposure_sum,
        vault.lattice_blinding_sum,
    ));
    assert!(
        !ObliviousTelemetryVault::verify_sealed_batch_audit(&seal, public_sum, forged_v, forged_r),
        "SHA-256 batch binding seal must defeat B^-1 linear equivocation forgery!"
    );
}

#[test]
fn test_phase3_stamped_shm_reconnect_resume_and_c_abi_submit_poll() {
    let path = unique_tmp("fgshm2_resume");
    let gw_chan = FastStampedShmChannel::create(&path, 1).unwrap();
    let mut gw_ep = gw_chan.gateway_endpoint();

    // Phase A: Initial pod sends 5 orders and receives 5 verdicts, then exits/drops
    {
        let pod_chan = FastStampedShmChannel::open(&path).unwrap();
        let mut pod_ep = pod_chan.pod_endpoint();
        for seq in 1..=5u64 {
            assert!(pod_ep.try_publish_order_in_place(|o| {
                o.cl_ord_id_hash = 1000 + seq;
                o.price_ticks = 58_000;
                o.qty = seq;
            }));
            let ord = gw_ep.try_poll_order_in_place(|o| *o).unwrap();
            assert_eq!(ord.cl_ord_id_hash, 1000 + seq);
            assert!(gw_ep.try_publish_verdict_in_place(|v| {
                v.cl_ord_id_hash = ord.cl_ord_id_hash;
                v.wire_seq = seq;
                v.status = VERDICT_APPROVED;
            }));
            let v = pod_ep.wait_verdict_in_place(|x| *x);
            assert_eq!(v.wire_seq, seq);
        }
    }

    // Phase B: Restarted Rust pod resumes cleanly via pod_endpoint_resuming()!
    {
        let pod_chan2 = FastStampedShmChannel::open(&path).unwrap();
        let mut pod_ep2 = pod_chan2.pod_endpoint_resuming();
        assert!(pod_ep2.try_publish_order_in_place(|o| {
            o.cl_ord_id_hash = 2006;
            o.price_ticks = 58_200;
            o.qty = 6;
        }));
        let ord = gw_ep.try_poll_order_in_place(|o| *o).expect("gateway must immediately see resumed seq 6");
        assert_eq!(ord.cl_ord_id_hash, 2006);
        assert!(gw_ep.try_publish_verdict_in_place(|v| {
            v.cl_ord_id_hash = 2006;
            v.wire_seq = 6;
            v.status = VERDICT_APPROVED;
        }));
        let v = pod_ep2.wait_verdict_in_place(|x| *x);
        assert_eq!(v.cl_ord_id_hash, 2006);
        assert_eq!(v.wire_seq, 6);
    }

    // Phase C: C-ABI client opens the SAME active FGSHM002 channel, submits order 7 & polls verdict 7!
    let cpath = CString::new(path.to_str().unwrap()).unwrap();
    unsafe {
        let handle = fingate_stamped_shm_open(cpath.as_ptr());
        assert!(!handle.is_null());
        let ev = NormalizedOrderEvent {
            cl_ord_id_hash: 3007,
            price_ticks: 58_300,
            qty: 7,
            ..Default::default()
        };
        assert_eq!(fingate_stamped_shm_submit_order(handle, &ev), 0);
        let ord = gw_ep.try_poll_order_in_place(|o| *o).expect("gateway must see C-ABI seq 7");
        assert_eq!(ord.cl_ord_id_hash, 3007);
        assert!(gw_ep.try_publish_verdict_in_place(|v| {
            v.cl_ord_id_hash = 3007;
            v.wire_seq = 7;
            v.status = VERDICT_APPROVED;
        }));
        let mut out_v = ShmOrderVerdict::default();
        assert_eq!(fingate_stamped_shm_poll_verdict(handle, &mut out_v), 1);
        assert_eq!(out_v.cl_ord_id_hash, 3007);
        assert_eq!(out_v.wire_seq, 7);
        assert_eq!(fingate_stamped_shm_poll_verdict(handle, &mut out_v), 0);
        fingate_stamped_shm_close(handle);
    }

    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_phase3_vsr_net_commit_after_quorum_dedup_prepare_ok_and_dvc_sync() {
    let mut cluster = VsrNetCluster::bind_local().unwrap();

    // 1. Send raw Prepare directly to Backup 1 WITHOUT Commit -> commit_number MUST stay 0!
    let entry1 = VsrLogEntry::new(1, 1, b"UNCOMMITTED-OP-1");
    let raw_prep = VsrWireDatagram {
        msg_type: VSR_MSG_PREPARE,
        sender_id: 0,
        payload_len: entry1.payload_len,
        view_number: 1,
        op_number: 1,
        payload: entry1.payload,
        entry_crc: entry1.crc32,
    };
    let mut pkt = [0u8; VSR_WIRE_SIZE];
    raw_prep.encode(&mut pkt);
    let injector = UdpSocket::bind("127.0.0.1:0").unwrap();
    injector.send_to(&pkt, cluster.nodes[1].local_addr).unwrap();
    std::thread::sleep(Duration::from_millis(2));
    assert!(cluster.nodes[1].poll_udp_inbox() >= 1);
    assert_eq!(cluster.nodes[1].log.len(), 1);
    assert_eq!(
        cluster.nodes[1].commit_number, 0,
        "VSR safety: backup must NOT advance commit_number on Prepare before Commit!"
    );

    // Wait for Backup 1's PrepareOk to arrive on Node 0 and drain it cleanly before step 2
    for _ in 0..50 {
        if cluster.nodes[0].poll_udp_inbox() >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    // 2. Duplicate PrepareOk spoofing: isolate both backups & inject two PrepareOk with sender_id=0 (self)
    cluster.nodes[1].online = false;
    cluster.nodes[2].online = false;
    let dup_ack = VsrWireDatagram {
        msg_type: VSR_MSG_PREPARE_OK,
        sender_id: 0, // duplicate of primary self!
        payload_len: 0,
        view_number: 1,
        op_number: 1,
        payload: [0u8; 64],
        entry_crc: 0,
    };
    dup_ack.encode(&mut pkt);
    injector.send_to(&pkt, cluster.nodes[0].local_addr).unwrap();
    injector.send_to(&pkt, cluster.nodes[0].local_addr).unwrap();
    let res = cluster.submit_order_udp(0, b"NO-QUORUM-OP");
    assert!(
        matches!(res, Err(VsrError::NoQuorum { acks: 1, required: 2 })),
        "duplicate sender PrepareOk must NOT forge quorum: {:?}",
        res
    );

    // 3. Re-enable backups, commit op 1 & op 2 cleanly -> all online backups advance commit_number to 2!
    cluster.nodes[1].online = true;
    cluster.nodes[2].online = true;
    assert_eq!(cluster.submit_order_udp(0, b"REAL-OP-1").unwrap(), 1);
    assert_eq!(cluster.submit_order_udp(0, b"REAL-OP-2").unwrap(), 2);
    assert_eq!(cluster.nodes[0].commit_number, 2);
    assert_eq!(cluster.nodes[1].commit_number, 2);
    assert_eq!(cluster.nodes[2].commit_number, 2);

    // 4. DoViewChange suffix sync: truncate future Primary (node 1) log to 1 entry, crash node 0,
    //    and elect view 2 -> node 1 MUST recover op 2 from node 2 over real UDP during DoViewChange!
    cluster.nodes[1].log.truncate(1);
    cluster.nodes[1].commit_number = 1;
    cluster.nodes[0].online = false;
    let new_view = cluster.elect_new_view_udp(1).unwrap();
    assert_eq!(new_view, 2);
    assert_eq!(cluster.nodes[1].log.len(), 2, "new primary must sync missing op 2 via DoViewChange + UDP repair");
    assert_eq!(cluster.nodes[1].commit_number, 2);
}

#[test]
fn test_phase3_testnet_bridge_stdin_secret_hygiene() {
    let cfg = build_curl_stdin_config("my\"secret\nkey", "symbol=BTCUSDT&signature=abc123\r\n");
    assert!(cfg.contains("header = \"X-MBX-APIKEY: my\\\"secretkey\"\n"));
    assert!(cfg.contains("data-raw = \"symbol=BTCUSDT&signature=abc123\"\n"));
    assert_eq!(cfg.lines().count(), 2);
}
