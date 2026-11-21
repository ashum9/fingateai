//! Track D (Phases D1–D8): Comprehensive Integration Test Suite for FinGate Engineering Mastery.

use std::collections::HashMap;
use std::ffi::CString;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use traffic_gateway::admin::control::{
    ControlPlaneState, STAGE_CODEC, STAGE_INGRESS, STAGE_ORDER_FSM, STAGE_RISK_GREEKS,
    STAGE_UPLINK, STAGE_WAL,
};
use traffic_gateway::ffi::{
    fingate_abi_version, fingate_shm_close, fingate_shm_connect, fingate_shm_create,
    fingate_shm_poll_verdict, fingate_shm_submit_order,
};
use traffic_gateway::fix::wire::{FixFrameBuilder, FixTcpDefragmenter, FixWireView};
use traffic_gateway::ipc::shm_channel::{
    MappedShmChannel, ShmOrderVerdict, VERDICT_APPROVED, VERDICT_FILLED, VERDICT_REJECTED,
};
use traffic_gateway::oms::order_fsm::{OrderLifecycleFsm, OrderState};
use traffic_gateway::protocol::boe3::{decode_boe3_zero_copy, encode_boe3_new_order};
use traffic_gateway::protocol::fast_json::decode_fast_json_zero_copy;
use traffic_gateway::protocol::nse_trim::{
    decode_nse_trim_zero_copy, encode_nse_trim_order, NSE_TRIM_TX_NEW_ORDER,
};
use traffic_gateway::protocol::ouch5::{
    decode_ouch5_zero_copy, encode_ouch5_enter, encode_ouch5_replace,
};
use traffic_gateway::protocol::sbe_ilink3::{decode_ilink3_zero_copy, encode_ilink3_new_order};
use traffic_gateway::protocol::{
    normalize_fix_view, NormalizedOrderEvent, ACTION_NEW, ACTION_REPLACE, PROTO_BOE3,
    PROTO_FAST_JSON, PROTO_FIX44, PROTO_NSE_TRIM, PROTO_OUCH5, PROTO_SBE_ILINK3, SIDE_BUY,
    SIDE_SELL,
};
use traffic_gateway::reconcile::{FastDropCopyReconciler, FastReconcileOutcome, ReconcileConfig};
use traffic_gateway::risk::engine::{AccountRiskConfig, InstrumentRiskConfig, PreTradeRiskEngine};
use traffic_gateway::risk::portfolio_greeks::{
    ContractGreeks, PortfolioGreekLimits, PortfolioGreeksEngine, PortfolioRiskRejection,
    SpanRiskArray,
};
use traffic_gateway::shield::ingress::LockFreeSessionShieldServer;
use traffic_gateway::shield::vsr_consensus::{VsrCluster, VsrError, VsrRole};
use traffic_gateway::uplink::{LiveVenueTwinServer, VenueUplinkSession};
use traffic_gateway::wal::mmap_replay::{
    open_direct_io_file, DirectIoAlignedBuf, MmapWalReplayer,
};
use traffic_gateway::wal::{SyncMode, WriteAheadLog};

fn make_test_risk() -> PreTradeRiskEngine {
    let mut risk = PreTradeRiskEngine::new();
    risk.register_account(AccountRiskConfig {
        account_id: "TRACK_D_ACC".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 500_000_000,
        gcra_tau_ns: 100,
        gcra_burst_limit_ns: 1_000_000_000,
    });
    risk.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 500,
            max_order_notional: 100_000_000,
            price_collar_bps: 1000,
            reference_price: 95_000,
        },
    );
    risk
}

// =========================================================================
// Phase D1: Zero-Copy POSIX Shared-Memory IPC + LockFree Core Polling
// =========================================================================
#[tokio::test]
async fn test_d1_posix_shm_attached_to_lock_free_server_and_heartbeat_cod() {
    let shm_path = std::env::temp_dir().join(format!(
        "fingate_d1_test_{}.shm",
        std::process::id()
    ));
    let gw_shm = Arc::new(MappedShmChannel::create(&shm_path, 0).expect("create SHM"));
    let pod_shm = MappedShmChannel::attach(&shm_path).expect("attach SHM");

    // Verify pod heartbeat liveness check for Cancel-on-Disconnect
    pod_shm.pulse_pod_heartbeat(1_000_000);
    assert!(!gw_shm.is_pod_heartbeat_stale(1_500_000, 1_000_000));
    assert!(gw_shm.is_pod_heartbeat_stale(5_000_000, 1_000_000));

    let server = LockFreeSessionShieldServer::bind("127.0.0.1:0", "FG-D1", make_test_risk(), None, None)
        .await
        .expect("bind server");
    server.attach_shm_channel(gw_shm.clone()).expect("attach SHM to fingate-core-0");

    // 1. Valid order submitted over SHM -> Approved
    pod_shm
        .pod_try_submit(NormalizedOrderEvent {
            cl_ord_id_hash: 0x1111_2222,
            orig_cl_ord_id_hash: 0,
            price_ticks: 95_000,
            qty: 10,
            algo_id_hash: 0,
            ingress_tsc: 100,
            account_slot: 0,
            symbol_slot: 1,
            pod_slot: 0,
            side: SIDE_BUY,
            action: ACTION_NEW,
            protocol_id: PROTO_OUCH5,
            flags: 0,
            _pad: [0; 6],
        })
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let verdict = loop {
        if let Some(v) = pod_shm.pod_try_poll_verdict() {
            break v;
        }
        assert!(Instant::now() < deadline, "SHM verdict timed out");
        std::hint::spin_loop();
    };
    assert_eq!(verdict.cl_ord_id_hash, 0x1111_2222);
    assert_eq!(verdict.status, VERDICT_APPROVED);
    assert!(verdict.wire_seq >= 1);

    // 2. Fat-finger order (qty=9999 > 500) -> Rejected inline over SHM
    pod_shm
        .pod_try_submit(NormalizedOrderEvent {
            cl_ord_id_hash: 0x3333_4444,
            orig_cl_ord_id_hash: 0,
            price_ticks: 95_000,
            qty: 9999,
            algo_id_hash: 0,
            ingress_tsc: 200,
            account_slot: 0,
            symbol_slot: 1,
            pod_slot: 0,
            side: SIDE_BUY,
            action: ACTION_NEW,
            protocol_id: PROTO_OUCH5,
            flags: 0,
            _pad: [0; 6],
        })
        .unwrap();

    let verdict_rej = loop {
        if let Some(v) = pod_shm.pod_try_poll_verdict() {
            break v;
        }
        assert!(Instant::now() < deadline, "SHM reject verdict timed out");
        std::hint::spin_loop();
    };
    assert_eq!(verdict_rej.cl_ord_id_hash, 0x3333_4444);
    assert_eq!(verdict_rej.status, VERDICT_REJECTED);

    server.shutdown();
    let _ = std::fs::remove_file(&shm_path);
}

// =========================================================================
// Phase D2: All 6 Zero-Copy Protocols + FIX Repeating Groups
// =========================================================================
#[test]
fn test_d2_all_six_zero_copy_codecs_and_fix_repeating_groups() {
    // 1. FIX 4.4 with Repeating Groups (NoLegs=555/LegSymbol=600 & NoPartyIDs=453/PartyID=448)
    let mut b = FixFrameBuilder::new();
    b.push_str(35, "D")
        .push_u64(34, 7)
        .push_str(11, "FIX-D2-1")
        .push_str(55, "SPX_STRADDLE")
        .push_str(54, "2")
        .push_u64(38, 25)
        .push_u64(44, 5800)
        .push_u64(555, 2)
        .push_str(600, "SPX_5800C")
        .push_str(600, "SPX_5800P")
        .push_u64(453, 2)
        .push_str(448, "DESK_ALPHA")
        .push_str(448, "CLEAR_CME");
    let fix_bytes = b.finish_soh_bytes(false, false);
    let view = FixWireView::parse_and_validate(&fix_bytes).unwrap();
    let legs: Vec<&str> = view.repeating_group_iter(555, 600).collect();
    let parties: Vec<&str> = view.repeating_group_iter(453, 448).collect();
    assert_eq!(legs, vec!["SPX_5800C", "SPX_5800P"]);
    assert_eq!(parties, vec!["DESK_ALPHA", "CLEAR_CME"]);
    let ev_fix = normalize_fix_view(&view, 0, 1, 2, 10).unwrap();
    assert_eq!(ev_fix.protocol_id, PROTO_FIX44);
    assert_eq!(ev_fix.side, SIDE_SELL);
    assert_eq!(ev_fix.qty, 25);

    // 2. Nasdaq OUCH 5.0 (Big-Endian Enter & Replace)
    let mut ouch_enter = [0u8; 32];
    encode_ouch5_enter(4242, false, 300, b"NVDA", 145_2500, &mut ouch_enter);
    let ev_ouch = decode_ouch5_zero_copy(&ouch_enter, 1, 2, 20).unwrap();
    assert_eq!(ev_ouch.protocol_id, PROTO_OUCH5);
    assert_eq!(ev_ouch.cl_ord_id_hash, 4242);
    assert_eq!(ev_ouch.side, SIDE_SELL);
    assert_eq!(ev_ouch.qty, 300);
    assert_eq!(ev_ouch.price_ticks, 145_2500);

    let mut ouch_repl = [0u8; 25];
    encode_ouch5_replace(4242, 4243, 450, 145_5000, &mut ouch_repl);
    let ev_ouch_r = decode_ouch5_zero_copy(&ouch_repl, 1, 2, 21).unwrap();
    assert_eq!(ev_ouch_r.action, ACTION_REPLACE);
    assert_eq!(ev_ouch_r.orig_cl_ord_id_hash, 4242);
    assert_eq!(ev_ouch_r.cl_ord_id_hash, 4243);
    assert_eq!(ev_ouch_r.qty, 450);

    // 3. Cboe BOE3 (Little-Endian)
    let mut boe = [0u8; 56];
    encode_boe3_new_order(99, b"CBOE-001", true, 500, b"SPY", 590_0000, &mut boe);
    let ev_boe = decode_boe3_zero_copy(&boe, 0, 0, 30).unwrap();
    assert_eq!(ev_boe.protocol_id, PROTO_BOE3);
    assert_eq!(ev_boe.qty, 500);
    assert_eq!(ev_boe.price_ticks, 590_0000);

    // 4. CME iLink 3 SBE (Template 514)
    let mut ilink = [0u8; 40];
    encode_ilink3_new_order(888_001, 55, false, 15, 5850_25, &mut ilink);
    let ev_sbe = decode_ilink3_zero_copy(&ilink, 0, 0, 40).unwrap();
    assert_eq!(ev_sbe.protocol_id, PROTO_SBE_ILINK3);
    assert_eq!(ev_sbe.cl_ord_id_hash, 888_001);
    assert_eq!(ev_sbe.side, SIDE_SELL);
    assert_eq!(ev_sbe.qty, 15);

    // 5. NSE India Trimmed NNF (SEBI 13-digit AlgoID)
    let mut nse = [0u8; 48];
    encode_nse_trim_order(
        NSE_TRIM_TX_NEW_ORDER,
        35001,
        true,
        75,
        2_480_000,
        777_001,
        9_876_543_210_123,
        0,
        &mut nse,
    );
    let ev_nse = decode_nse_trim_zero_copy(&nse, 0, 0, 50).unwrap();
    assert_eq!(ev_nse.protocol_id, PROTO_NSE_TRIM);
    assert_eq!(ev_nse.algo_id_hash, 9_876_543_210_123);
    assert_eq!(ev_nse.qty, 75);

    // 6. FastJSON byte-slice scanner
    let js = br#"{"cl_ord_id":"BOT-7","symbol":"ETH-USDT","side":"SELL","price":3250,"qty":40,"algo_id":"SEBI999"}"#;
    let ev_js = decode_fast_json_zero_copy(js, 0, 0, 60).unwrap();
    assert_eq!(ev_js.protocol_id, PROTO_FAST_JSON);
    assert_eq!(ev_js.side, SIDE_SELL);
    assert_eq!(ev_js.qty, 40);
    assert_eq!(ev_js.price_ticks, 3250);
}

// =========================================================================
// Phase D3: Formal In-Flight 35=G Race FSM + Zero-Alloc FastDropCopyReconciler
// =========================================================================
#[test]
fn test_d3_order_fsm_35g_fill_and_cancel_reject_races_and_fast_drop_copy() {
    let mut fsm = OrderLifecycleFsm::with_capacity(64);

    // Scenario 1: Size-up 100 -> 150, concurrent PartialFill(40), then Replace Ack -> leaves = 110
    let t0 = fsm.submit_new(1001, 0, 1, true, 100, 500).unwrap();
    assert_eq!(t0.exposure_delta, 100);
    let t1 = fsm.request_replace(1001, 1002, 150, 501).unwrap();
    assert_eq!(t1.state, OrderState::PendingReplace);
    assert_eq!(t1.exposure_delta, 50); // Invariant I9 conservative +50 hold!
    assert_eq!(fsm.total_reserved_exposure_qty(), 150);

    let t2 = fsm.on_fill(1001, 40).unwrap(); // PartialFill arrives against OLD ClOrdID while replace in flight!
    assert_eq!(t2.cum_qty, 40);
    assert_eq!(t2.reserved_exposure_qty, 110); // max(100-40, 150-40) = 110
    assert_eq!(t2.exposure_delta, -40);
    fsm.verify_invariants().unwrap();

    let t3 = fsm.on_replace_ack(1002).unwrap();
    assert_eq!(t3.state, OrderState::PartiallyFilled);
    assert_eq!(t3.working_qty, 150);
    assert_eq!(t3.leaves_qty, 110);
    assert_eq!(t3.exposure_delta, 0);
    fsm.verify_invariants().unwrap();

    // Scenario 2: Size-up 100 -> 160, concurrent PartialFill(30), then CancelReject (35=9) -> reverts to leaves=70!
    fsm.submit_new(2001, 0, 1, true, 100, 500).unwrap();
    fsm.request_replace(2001, 2002, 160, 505).unwrap();
    fsm.on_fill(2001, 30).unwrap();
    let t_rej = fsm.on_cancel_reject(2002).unwrap();
    assert_eq!(t_rej.working_qty, 100);
    assert_eq!(t_rej.leaves_qty, 70);
    assert_eq!(t_rej.exposure_delta, -60); // Released the rejected +60 conservative hold!
    fsm.verify_invariants().unwrap();

    // Scenario 3: Size-down 100 -> 60, concurrent Fill(70) exceeds pending target -> Replace Ack resolves to Filled!
    fsm.submit_new(3001, 0, 1, false, 100, 500).unwrap();
    let td = fsm.request_replace(3001, 3002, 60, 499).unwrap();
    assert_eq!(td.exposure_delta, 0); // Size-down does NOT release exposure until venue confirms!
    fsm.on_fill(3001, 70).unwrap();
    let tack = fsm.on_replace_ack(3002).unwrap();
    assert_eq!(tack.state, OrderState::Filled);
    assert_eq!(tack.leaves_qty, 0);
    assert_eq!(tack.exposure_delta, -30); // Releases remaining 30 safely
    fsm.verify_invariants().unwrap();

    // Zero-Alloc FastDropCopyReconciler test: Matched + Duplicate + Phantom Fill
    let mut dc = FastDropCopyReconciler::new(&ReconcileConfig::default());
    assert!(dc.register_internal_order_fast(b"CL-1", b"BTC", 1, 100, 950_000_000));
    assert!(dc.record_internal_fill_fast(b"CL-1", 100, 950_000_000));

    let mut fb = FixFrameBuilder::new();
    fb.push_str(35, "8")
        .push_u64(34, 1)
        .push_str(17, "EX-1")
        .push_str(11, "CL-1")
        .push_str(55, "BTC")
        .push_str(54, "1")
        .push_str(150, "2")
        .push_u64(32, 100)
        .push_str(31, "95000.00")
        .push_u64(14, 100);
    let raw = fb.finish_soh_bytes(false, false);
    let v = FixWireView::parse_and_validate(&raw).unwrap();
    assert_eq!(
        dc.reconcile_wire_fast(&v, 1_000),
        FastReconcileOutcome::Matched { reconciled_qty: 100 }
    );
    // Retransmitted same ExecID -> idempotent DuplicateExecId
    assert_eq!(
        dc.reconcile_wire_fast(&v, 2_000),
        FastReconcileOutcome::DuplicateExecId
    );
    assert_eq!(dc.symbol_drift(b"BTC"), 0);

    // Unknown ClOrdID -> PhantomFill trips kill switch
    let mut pb = FixFrameBuilder::new();
    pb.push_str(35, "8")
        .push_u64(34, 2)
        .push_str(17, "EX-PHANTOM")
        .push_str(11, "UNKNOWN-999")
        .push_str(55, "BTC")
        .push_str(54, "1")
        .push_str(150, "2")
        .push_u64(32, 50)
        .push_str(31, "95000.00")
        .push_u64(14, 50);
    let raw_p = pb.finish_soh_bytes(false, false);
    let vp = FixWireView::parse_and_validate(&raw_p).unwrap();
    assert_eq!(
        dc.reconcile_wire_fast(&vp, 3_000),
        FastReconcileOutcome::PhantomFill { unmatched_qty: 50 }
    );
    assert!(dc.kill_switch_tripped);
}

// =========================================================================
// Phase D4: SIMD Portfolio Derivatives Risk (Greeks + 16-pt SPAN + Hedging + House Group)
// =========================================================================
#[test]
fn test_d4_simd_portfolio_greeks_span_hedging_and_house_margin_rollup() {
    let mut eng = PortfolioGreeksEngine::new(4, 2, 4);
    let acc_lim = PortfolioGreekLimits {
        max_abs_delta_e4: 1_000_000, // 100.0 delta
        max_abs_gamma_e4: 500_000,
        max_abs_vega_e4: 500_000,
        max_span_loss: 10_000,
    };
    let house_lim = PortfolioGreekLimits {
        max_abs_delta_e4: 1_200_000, // 120.0 house delta across both sub-accounts!
        max_abs_gamma_e4: 800_000,
        max_abs_vega_e4: 800_000,
        max_span_loss: 14_000,
    };
    eng.configure_account(0, 0, acc_lim);
    eng.configure_account(1, 0, acc_lim);
    eng.configure_house_group(0, house_lim);

    // Contract 1: ATM Call (+0.50 delta, downside SPAN loss = -100/contract)
    eng.set_contract_greeks(
        1,
        ContractGreeks {
            delta_e4: 5_000,
            gamma_e4: 500,
            vega_e4: 1_000,
            theta_e4: -100,
            span: SpanRiskArray {
                scenarios: [
                    -100, -80, -60, -40, -20, 0, 20, 40, -90, -70, -50, -30, 10, 30, 50, 70,
                ],
            },
        },
    );
    // Contract 2: Underlying Future (+1.00 delta, exact opposing hedge when shorted!)
    eng.set_contract_greeks(
        2,
        ContractGreeks {
            delta_e4: 10_000,
            gamma_e4: 0,
            vega_e4: 0,
            theta_e4: 0,
            span: SpanRiskArray {
                scenarios: [
                    -180, -140, -100, -60, -20, 0, 20, 60, -160, -120, -80, -40, 20, 40, 80, 120,
                ],
            },
        },
    );

    // 1. Account 0 buys 100 calls -> delta=+50.0, worst SPAN=-10,000 (right at limit -> Approved!)
    eng.check_and_commit_order(0, 1, true, 100).unwrap();

    // 2. Account 0 tries to buy 10 more calls -> breaches SPAN margin (-11,000 < -10,000 -> Rejected!)
    assert_eq!(
        eng.check_and_commit_order(0, 1, true, 10),
        Err(PortfolioRiskRejection::AccountSpanMarginExceeded)
    );

    // 3. Account 0 sells 50 underlying futures to HEDGE -> net delta drops +50.0 -> 0.0, SPAN improves! -> Approved!
    eng.check_and_commit_order(0, 2, false, 50).unwrap();
    assert_eq!(eng.account_state(0).unwrap().net_delta_e4, 0);

    // 4. Cross-account House Margin Group check: Account 0 buys 80 futures (+80 delta),
    //    Account 1 tries to buy 50 futures (+50 delta -> House = 130 > 120 ceiling -> HouseDeltaLimitExceeded!)
    eng.configure_account(0, 0, PortfolioGreekLimits { max_span_loss: 500_000, ..acc_lim });
    eng.configure_account(1, 0, PortfolioGreekLimits { max_span_loss: 500_000, ..acc_lim });
    eng.configure_house_group(0, PortfolioGreekLimits { max_span_loss: 500_000, ..house_lim });
    eng.check_and_commit_order(0, 2, true, 80).unwrap();
    assert_eq!(
        eng.check_and_commit_order(1, 2, true, 50),
        Err(PortfolioRiskRejection::HouseDeltaLimitExceeded)
    );
}

// =========================================================================
// Phase D5: 3-Node VSR Quorum Fencing HA + Bitrot Peer Repair + O_DIRECT/mmap WAL
// =========================================================================
#[test]
fn test_d5_vsr_quorum_fencing_zero_split_brain_bitrot_repair_and_mmap_replay() {
    let mut cluster = VsrCluster::new();
    // View 1: Node 0 is Primary
    let r1 = cluster.submit_order_on_node(0, b"ORD-1").unwrap();
    let r2 = cluster.submit_order_on_node(0, b"ORD-2").unwrap();
    assert_eq!((r1.op_number, r1.fencing_view), (1, 1));
    assert_eq!((r2.op_number, r2.fencing_view), (2, 1));

    // Freeze & partition Primary 0 -> Backups (1 & 2) elect View 2 (Primary = Node 1)
    cluster.set_frozen(0, true);
    cluster.set_partitioned(0, true);
    let new_view = cluster.trigger_view_change(1).unwrap();
    assert_eq!(new_view, 2);
    assert_eq!(cluster.replicas[1].role, VsrRole::Primary);

    // Commit new order on View 2 Primary (Node 1)
    let r3 = cluster.submit_order_on_node(1, b"ORD-3-VIEW2").unwrap();
    assert_eq!((r3.op_number, r3.fencing_view), (3, 2));

    // Old Primary (Node 0) unfreezes with stale View 1 and tries split-brain order!
    cluster.set_frozen(0, false);
    let stale_err = cluster.submit_order_on_node(0, b"SPLIT-BRAIN-ORDER").unwrap_err();
    assert_eq!(
        stale_err,
        VsrError::StaleFencingView {
            attempted_view: 1,
            active_view: 2
        }
    );
    assert_eq!(cluster.split_brain_attempts_blocked, 1);

    // Reconnect Node 0 -> steps down to Backup and catches up op 3
    cluster.set_partitioned(0, false);
    let caught = cluster.catchup_replica(0);
    assert_eq!(caught, 1);
    assert_eq!(cluster.replicas[0].role, VsrRole::Backup);
    assert_eq!(cluster.replicas[0].log.len(), 3);

    // Silent Disk Sector Bitrot on Replica 2 op 2 -> Protocol-Aware Peer Repair heals it!
    assert!(cluster.inject_disk_bitrot(2, 2));
    assert!(!cluster.replicas[2].log[1].verify_crc());
    let healed = cluster.repair_bitrot_from_peers(2).unwrap();
    assert_eq!(healed, 1);
    assert!(cluster.replicas[2].log[1].verify_crc());
    assert_eq!(cluster.replicas[2].log[1], cluster.replicas[1].log[1]);
    cluster.verify_cluster_invariants().unwrap();

    // DirectIoAlignedBuf 4KB alignment + MmapWalReplayer zero-copy scan
    let abuf = DirectIoAlignedBuf::new(8192).unwrap();
    assert!(abuf.is_sector_aligned());
    assert_eq!(abuf.len(), 8192);

    let wal_path = std::env::temp_dir().join(format!(
        "fingate_d5_mmap_wal_{}.wal",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&wal_path);
    let _direct_probe = open_direct_io_file(&wal_path).unwrap();
    drop(_direct_probe);
    let _ = std::fs::remove_file(&wal_path);

    let mut wal = WriteAheadLog::open(&wal_path, SyncMode::None).unwrap();
    for seq in 1..=2_000u64 {
        wal.append(seq, 1_000_000 + seq, 0, b"8=FIX.4.4\x0135=D\x0155=BTC\x01").unwrap();
    }
    wal.flush().unwrap();
    let expected_hash = wal.last_hash();
    drop(wal);

    let replayer = MmapWalReplayer::open(&wal_path).unwrap();
    let mut visited = 0u64;
    let summary = replayer.replay_zero_copy(true, |hdr, payload| {
        assert_eq!(payload, b"8=FIX.4.4\x0135=D\x0155=BTC\x01");
        assert!(hdr.seq_num >= 1);
        visited += 1;
    });
    assert_eq!(visited, 2_000);
    assert_eq!(summary.records_verified, 2_000);
    assert_eq!(summary.trailing_corrupt_bytes, 0);
    assert_eq!(summary.final_hash, expected_hash);
    let _ = std::fs::remove_file(&wal_path);
}

// =========================================================================
// Phase D7: Real 3-Hop Live Outbound TCP Venue + Secondary Drop-Copy Sync
// =========================================================================
#[tokio::test]
async fn test_d7_live_3hop_shm_to_real_outbound_tcp_venue_and_drop_copy() {
    // 1. Spin up REAL separate TCP Exchange Venue (Order Entry + Drop Copy listeners)
    let venue = LiveVenueTwinServer::start("LIVE_EXCH").await.expect("start live venue");

    // 2. Connect FinGate's real outbound VenueUplinkSession (Logon 35=A) + real Drop-Copy TCP socket
    let mut uplink = VenueUplinkSession::connect_and_logon(
        venue.oe_addr,
        "FINGATE_GW",
        "LIVE_EXCH",
    )
    .await
    .expect("outbound logon");
    assert!(uplink.logged_on);

    let mut dc_stream = TcpStream::connect(venue.drop_copy_addr)
        .await
        .expect("connect drop copy");
    dc_stream.set_nodelay(true).unwrap();
    let mut dc_defrag = FixTcpDefragmenter::new();
    let mut dc_reconciler = FastDropCopyReconciler::new(&ReconcileConfig::default());

    // 3. Create Strategy Pod <-> FinGate POSIX SHM channel + real WAL + OMS FSM
    let shm_path = std::env::temp_dir().join(format!("fingate_d7_shm_{}.shm", std::process::id()));
    let wal_path = std::env::temp_dir().join(format!("fingate_d7_wal_{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&wal_path);
    let gw_shm = MappedShmChannel::create(&shm_path, 0).unwrap();
    let pod_shm = MappedShmChannel::attach(&shm_path).unwrap();
    let mut risk = make_test_risk();
    let mut fsm = OrderLifecycleFsm::with_capacity(64);
    let mut wal = WriteAheadLog::open(&wal_path, SyncMode::None).unwrap();

    // 4. Strategy Pod submits 5 real orders over POSIX SHM -> FinGate Risk -> Real Outbound TCP -> Venue -> Fill + Drop-Copy!
    for i in 1..=5u64 {
        pod_shm
            .pod_try_submit(NormalizedOrderEvent {
                cl_ord_id_hash: 7000 + i,
                orig_cl_ord_id_hash: 0,
                price_ticks: 95_000,
                qty: 20,
                algo_id_hash: 0,
                ingress_tsc: i * 1000,
                account_slot: 0,
                symbol_slot: 1,
                pod_slot: 0,
                side: SIDE_BUY,
                action: ACTION_NEW,
                protocol_id: PROTO_FIX44,
                flags: 0,
                _pad: [0; 6],
            })
            .unwrap();

        let (verdict, dc_out) = uplink
            .relay_one_shm_order_live(
                &gw_shm,
                &mut risk,
                &mut fsm,
                &mut wal,
                &mut dc_stream,
                &mut dc_defrag,
                &mut dc_reconciler,
                "BTC-USDT",
            )
            .await
            .expect("relay live order")
            .expect("order present");

        assert_eq!(verdict.status, VERDICT_FILLED);
        assert_eq!(verdict.cum_qty, 20);
        assert_eq!(dc_out, Some(FastReconcileOutcome::Matched { reconciled_qty: 20 }));

        let pod_verdict = pod_shm.pod_try_poll_verdict().expect("pod receives live verdict");
        assert_eq!(pod_verdict.cl_ord_id_hash, 7000 + i);
        assert_eq!(pod_verdict.status, VERDICT_FILLED);
    }

    assert_eq!(dc_reconciler.symbol_drift(b"BTC-USDT"), 0);
    assert!(!dc_reconciler.kill_switch_tripped);
    assert_eq!(wal.record_count(), 5);
    assert_eq!(
        venue.total_orders_executed.load(std::sync::atomic::Ordering::Relaxed),
        5
    );
    fsm.verify_invariants().unwrap();

    venue.shutdown();
    let _ = std::fs::remove_file(&shm_path);
    let _ = std::fs::remove_file(&wal_path);
}

// =========================================================================
// Phase D8: Polyglot C-ABI FFI + Live Python SHM SDK Interop + Stage Telemetry API
// =========================================================================
#[tokio::test]
async fn test_d8_c_abi_ffi_python_live_shm_roundtrip_and_stage_telemetry() {
    assert_eq!(fingate_abi_version(), 0x0001_0800);

    // 1. C-ABI FFI create -> connect -> submit -> gateway poll/reply -> FFI poll -> close
    let ffi_path = std::env::temp_dir().join(format!("fingate_d8_ffi_{}.shm", std::process::id()));
    let c_path = CString::new(ffi_path.to_str().unwrap()).unwrap();
    unsafe {
        let gw_h = fingate_shm_create(c_path.as_ptr(), 0);
        assert!(!gw_h.is_null());
        let pod_h = fingate_shm_connect(c_path.as_ptr());
        assert!(!pod_h.is_null());

        let ord = NormalizedOrderEvent {
            cl_ord_id_hash: 0xCAFE_BABE,
            orig_cl_ord_id_hash: 0,
            price_ticks: 95_000,
            qty: 12,
            algo_id_hash: 0,
            ingress_tsc: 100,
            account_slot: 0,
            symbol_slot: 1,
            pod_slot: 0,
            side: SIDE_BUY,
            action: ACTION_NEW,
            protocol_id: PROTO_OUCH5,
            flags: 0,
            _pad: [0; 6],
        };
        assert_eq!(fingate_shm_submit_order(pod_h, &ord), 0);

        let rust_gw = MappedShmChannel::attach(&ffi_path).unwrap();
        let polled = rust_gw.gateway_try_poll_order().unwrap();
        assert_eq!(polled.cl_ord_id_hash, 0xCAFE_BABE);
        rust_gw
            .gateway_try_publish_verdict(ShmOrderVerdict {
                cl_ord_id_hash: polled.cl_ord_id_hash,
                wire_seq: 77,
                leaves_qty: 0,
                cum_qty: 12,
                last_px: 95_000,
                egress_tsc: 200,
                status: VERDICT_APPROVED,
                reject_code: 0,
                _pad: [0; 14],
            })
            .unwrap();

        let mut out_v = ShmOrderVerdict::default();
        assert_eq!(fingate_shm_poll_verdict(pod_h, &mut out_v), 1);
        assert_eq!(out_v.wire_seq, 77);
        assert_eq!(out_v.status, VERDICT_APPROVED);

        fingate_shm_close(pod_h);
        fingate_shm_close(gw_h);
    }
    let _ = std::fs::remove_file(&ffi_path);

    // 2. Live cross-process Rust Gateway <-> Python 3 SHM Strategy Pod (`sdk/python/fingate_shm.py`)!
    let py_shm_path = std::env::temp_dir().join(format!("fingate_d8_py_{}.shm", std::process::id()));
    let py_gw_shm = Arc::new(MappedShmChannel::create(&py_shm_path, 0).unwrap());
    let server = LockFreeSessionShieldServer::bind("127.0.0.1:0", "FG-PY", make_test_risk(), None, None)
        .await
        .expect("bind server");
    server.attach_shm_channel(py_gw_shm).unwrap();

    let output = Command::new("python3")
        .arg("sdk/python/fingate_shm.py")
        .arg("--roundtrip")
        .arg(py_shm_path.to_str().unwrap())
        .output()
        .expect("spawn python3 SHM client");
    server.shutdown();
    let _ = std::fs::remove_file(&py_shm_path);

    assert!(
        output.status.success(),
        "Python live SHM roundtrip failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("OK_ROUNDTRIP"), "unexpected python output: {}", stdout);

    // 3. Per-Stage Lock-Free Telemetry API (`GET /api/v1/telemetry/stages`)
    let cp = ControlPlaneState::new("secret-token");
    cp.vsr_view_epoch.store(3, std::sync::atomic::Ordering::Relaxed);
    cp.record_stage_latency_ns(STAGE_INGRESS, 140);
    cp.record_stage_latency_ns(STAGE_CODEC, 8);
    cp.record_stage_latency_ns(STAGE_RISK_GREEKS, 42);
    cp.record_stage_latency_ns(STAGE_ORDER_FSM, 18);
    cp.record_stage_latency_ns(STAGE_WAL, 75);
    cp.record_stage_latency_ns(STAGE_UPLINK, 12_000);

    let resp = cp.handle_request("GET", "/api/v1/telemetry/stages", &HashMap::new(), "");
    assert_eq!(resp.status_code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
    assert_eq!(parsed["vsr_view_epoch"], 3);
    assert_eq!(parsed["kill_switch_active"], false);
    assert_eq!(parsed["stages"].as_array().unwrap().len(), 6);
    assert_eq!(parsed["stages"][STAGE_CODEC]["samples"], 1);
    assert_eq!(parsed["stages"][STAGE_RISK_GREEKS]["mean_ns"], 42);
}
