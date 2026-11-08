//! FinGate Month 6 Integration Tests: Drop-Copy Reconciliation & Control Plane
//!
//! Verifies:
//! - Real-time drop-copy execution matching and state tracking.
//! - Sub-100ms position drift auto-halt and phantom fill protection.
//! - Enterprise control plane security and inspection endpoints.
//! - Full cross-month 6-layer end-to-end integration test.

use std::collections::HashMap;
use std::time::Duration;

use traffic_gateway::admin::control::ControlPlaneState;
use traffic_gateway::fix::wire::FixWireView;
use traffic_gateway::reconcile::{
    DropCopyExecutionReport, ReconcileConfig, ReconciliationEngine, ReconciliationOutcome,
};

#[test]
fn test_month6_drop_copy_matched_flow() {
    let mut config = ReconcileConfig::default();
    config.max_drift_shares = 100;

    let mut engine = ReconciliationEngine::new(config);
    let now_ns = 1_000_000_000u64;

    // Register 2 internal orders
    engine.register_internal_order("ORD-001", 101, "AAPL", 1, 100, 150.0, now_ns);
    engine.register_internal_order("ORD-002", 102, "MSFT", 2, 50, 300.0, now_ns);

    // Record internal execution
    assert!(engine.record_internal_fill("ORD-001", 100, 150.0, 0, now_ns + 100).is_ok());
    assert!(engine.record_internal_fill("ORD-002", 50, 300.0, 0, now_ns + 100).is_ok());

    // Ingest matching drop-copy execution for ORD-001
    let dc_ord1 = DropCopyExecutionReport {
        exec_id: "EX-1".to_string(),
        order_id: "VENUE-1".to_string(),
        cl_ord_id: "ORD-001".to_string(),
        symbol: "AAPL".to_string(),
        side: 1,
        exec_type: '2',
        ord_status: '2',
        last_qty: 100,
        last_px: 150.0,
        cum_qty: 100,
        leaves_qty: 0,
        timestamp_ns: now_ns + 200,
        venue: "NASDAQ".to_string(),
    };
    let outcome1 = engine.ingest_drop_copy_report(&dc_ord1, now_ns + 200);
    assert!(matches!(outcome1, ReconciliationOutcome::Matched { ref cl_ord_id, reconciled_qty: 100, .. } if cl_ord_id == "ORD-001"));

    // Ingest matching drop-copy execution for ORD-002
    let dc_ord2 = DropCopyExecutionReport {
        exec_id: "EX-2".to_string(),
        order_id: "VENUE-2".to_string(),
        cl_ord_id: "ORD-002".to_string(),
        symbol: "MSFT".to_string(),
        side: 2,
        exec_type: '2',
        ord_status: '2',
        last_qty: 50,
        last_px: 300.0,
        cum_qty: 50,
        leaves_qty: 0,
        timestamp_ns: now_ns + 250,
        venue: "NASDAQ".to_string(),
    };
    let outcome2 = engine.ingest_drop_copy_report(&dc_ord2, now_ns + 250);
    assert!(matches!(outcome2, ReconciliationOutcome::Matched { ref cl_ord_id, reconciled_qty: 50, .. } if cl_ord_id == "ORD-002"));

    // Positions should be balanced (0 drift)
    let aapl_pos = engine.get_position("AAPL").unwrap();
    assert_eq!(aapl_pos.drift(), 0);
    assert_eq!(aapl_pos.internal_net_pos, 100);
    assert_eq!(aapl_pos.drop_copy_net_pos, 100);

    let msft_pos = engine.get_position("MSFT").unwrap();
    assert_eq!(msft_pos.drift(), 0);
    assert_eq!(msft_pos.internal_net_pos, -50);
    assert_eq!(msft_pos.drop_copy_net_pos, -50);

    assert!(!engine.is_kill_switch_tripped());
}

#[test]
fn test_month6_phantom_fill_detection_and_emergency_trip() {
    let config = ReconcileConfig {
        halt_on_phantom_fill: true,
        ..Default::default()
    };
    let mut engine = ReconciliationEngine::new(config);
    let now_ns = 2_000_000_000u64;

    // Drop copy reports an execution for an order FinGate never placed!
    let phantom = DropCopyExecutionReport {
        exec_id: "PHANTOM-999".to_string(),
        order_id: "VENUE-GHOST".to_string(),
        cl_ord_id: "NON-EXISTENT-ORD".to_string(),
        symbol: "NVDA".to_string(),
        side: 1,
        exec_type: '2',
        ord_status: '2',
        last_qty: 500,
        last_px: 125.0,
        cum_qty: 500,
        leaves_qty: 0,
        timestamp_ns: now_ns,
        venue: "CME".to_string(),
    };

    let outcome = engine.ingest_drop_copy_report(&phantom, now_ns);
    assert!(matches!(outcome, ReconciliationOutcome::PhantomFill { .. }));
    assert!(engine.is_kill_switch_tripped());
    assert!(engine.trip_reason().unwrap().contains("NON-EXISTENT-ORD"));

    let summary = engine.summary();
    assert_eq!(summary.phantom_fills_count, 1);
    assert_eq!(summary.drift_halts_triggered, 1);
}

#[test]
fn test_month6_position_drift_timeout_100ms_auto_halt() {
    let config = ReconcileConfig {
        max_drift_shares: 50,
        max_drift_duration: Duration::from_millis(100),
        ..Default::default()
    };
    let mut engine = ReconciliationEngine::new(config);
    let t0 = 10_000_000_000u64;

    // Gateway thinks we bought 500 shares of AAPL
    engine.register_internal_order("ORD-DRIFT", 1, "AAPL", 1, 500, 150.0, t0);
    assert!(engine.record_internal_fill("ORD-DRIFT", 500, 150.0, 0, t0).is_ok());

    // Drop copy only reports 50 shares executed (drift = 450 shares > 50 shares threshold)
    let dc_report = DropCopyExecutionReport {
        exec_id: "EX-DRIFT-1".to_string(),
        order_id: "VENUE-DRIFT".to_string(),
        cl_ord_id: "ORD-DRIFT".to_string(),
        symbol: "AAPL".to_string(),
        side: 1,
        exec_type: '1',
        ord_status: '1',
        last_qty: 50,
        last_px: 150.0,
        cum_qty: 50,
        leaves_qty: 450,
        timestamp_ns: t0,
        venue: "BATS".to_string(),
    };
    engine.ingest_drop_copy_report(&dc_report, t0);

    // At t0 + 40ms: drift is ongoing, but <= 100ms -> NO halt yet
    let t_40ms = t0 + 40_000_000;
    assert!(!engine.check_drift_timeouts(t_40ms));
    assert!(!engine.is_kill_switch_tripped());

    // At t0 + 99ms: still within 100ms limit -> NO halt yet
    let t_99ms = t0 + 99_000_000;
    assert!(!engine.check_drift_timeouts(t_99ms));
    assert!(!engine.is_kill_switch_tripped());

    // At t0 + 105ms: duration 105ms > 100ms -> AUTOMATIC EMERGENCY HALT!
    let t_105ms = t0 + 105_000_000;
    let tripped = engine.check_drift_timeouts(t_105ms);
    assert!(tripped);
    assert!(engine.is_kill_switch_tripped());
    assert!(engine.trip_reason().unwrap().contains("Position drift on AAPL"));
}

#[test]
fn test_month6_price_deviation_and_volume_mismatch() {
    let mut engine = ReconciliationEngine::new(ReconcileConfig::default());
    let now_ns = 5_000_000_000u64;

    // Order placed at limit $100.0
    engine.register_internal_order("ORD-PX-DEV", 1, "TSLA", 1, 100, 100.0, now_ns);
    let _ = engine.record_internal_fill("ORD-PX-DEV", 100, 100.0, 0, now_ns);

    // Drop copy reports fill at $110.0 (10% deviation > 5% limit)
    let bad_px_report = DropCopyExecutionReport {
        exec_id: "EX-PX-1".to_string(),
        order_id: "VENUE-PX".to_string(),
        cl_ord_id: "ORD-PX-DEV".to_string(),
        symbol: "TSLA".to_string(),
        side: 1,
        exec_type: '2',
        ord_status: '2',
        last_qty: 100,
        last_px: 110.0,
        cum_qty: 100,
        leaves_qty: 0,
        timestamp_ns: now_ns + 1_000,
        venue: "ARCA".to_string(),
    };
    let outcome = engine.ingest_drop_copy_report(&bad_px_report, now_ns + 1_000);
    assert!(matches!(outcome, ReconciliationOutcome::PriceDeviation { deviation_pct, .. } if (deviation_pct - 0.10).abs() < 1e-4));
}

#[test]
fn test_month6_control_plane_endpoints_and_auth() {
    let cp = ControlPlaneState::new("top_secret_token_2026");
    let empty_headers = HashMap::new();

    // 1. Healthz
    let h_resp = cp.handle_request("GET", "/healthz", &empty_headers, "");
    assert_eq!(h_resp.status_code, 200);
    assert!(h_resp.body.contains("FinGate Session Shield"));

    // 2. Readyz
    let r_resp = cp.handle_request("GET", "/readyz", &empty_headers, "");
    assert_eq!(r_resp.status_code, 200);

    // 3. Unauthorized Trip
    let unauth_trip = cp.handle_request("POST", "/api/v1/killswitch/trip", &empty_headers, "trip");
    assert_eq!(unauth_trip.status_code, 401);

    // 4. Authorized Trip
    let mut auth_headers = HashMap::new();
    auth_headers.insert("authorization".to_string(), "Bearer top_secret_token_2026".to_string());
    let auth_trip = cp.handle_request("POST", "/api/v1/killswitch/trip", &auth_headers, "SEBI Compliance Trip");
    assert_eq!(auth_trip.status_code, 200);
    assert!(auth_trip.body.contains("EMERGENCY_KILL_SWITCH_TRIPPED"));

    // Readyz now 503
    let r_resp_halted = cp.handle_request("GET", "/readyz", &empty_headers, "");
    assert_eq!(r_resp_halted.status_code, 503);

    // Reproducer export
    let rep_export = cp.handle_request("GET", "/api/v1/reproducer/export", &auth_headers, "");
    assert_eq!(rep_export.status_code, 200);
    assert!(rep_export.body.contains("SEBI Compliance Trip"));

    // Reset kill switch
    let reset_resp = cp.handle_request("POST", "/api/v1/killswitch/reset", &auth_headers, "");
    assert_eq!(reset_resp.status_code, 200);
    let r_resp_cleared = cp.handle_request("GET", "/readyz", &empty_headers, "");
    assert_eq!(r_resp_cleared.status_code, 200);
}

#[test]
fn test_month6_end_to_end_six_month_full_platform_integration() {
    // -------------------------------------------------------------------------
    // Month 1: Zero-Copy Wire Scanner (FixWireView)
    // -------------------------------------------------------------------------
    let body = "35=8\x0134=101\x0111=CL-9901\x0117=EX-501\x0137=O-100\x01150=2\x0139=2\x0155=NVDA\x0154=1\x0132=200\x0131=115.50\x0114=200\x01151=0\x01";
    let prefix = format!("8=FIX.4.4\x019={}\x01{}", body.len(), body);
    let mut sum: u32 = 0;
    for &b in prefix.as_bytes() {
        sum += b as u32;
    }
    let cs = sum % 256;
    let raw_fix_fill = format!("{}10={:03}\x01", prefix, cs).into_bytes();

    let view = FixWireView::parse_and_validate(&raw_fix_fill).expect("Month 1 FixWireView failed");
    assert_eq!(view.msg_type().unwrap(), "8");

    // -------------------------------------------------------------------------
    // Month 2: Parse Drop Copy Report from Wire
    // -------------------------------------------------------------------------
    let dc_report = DropCopyExecutionReport::from_fix_wire(&view, 1_700_000_000_000, "COINBASE_DROPCOPY")
        .expect("Month 6 Wire Parse failed");
    assert_eq!(dc_report.cl_ord_id, "CL-9901");
    assert_eq!(dc_report.last_qty, 200);
    assert_eq!(dc_report.symbol, "NVDA");

    // -------------------------------------------------------------------------
    // Month 3: Pre-Trade Risk Core check
    // -------------------------------------------------------------------------
    use traffic_gateway::risk::engine::{AccountRiskConfig, InstrumentRiskConfig, PreTradeRiskEngine};
    let mut risk_engine = PreTradeRiskEngine::new();
    risk_engine.register_account(AccountRiskConfig {
        account_id: "POD-42".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 10_000_000,
        gcra_tau_ns: 1_000,
        gcra_burst_limit_ns: 1_000_000,
    });
    risk_engine.register_instrument(
        99,
        InstrumentRiskConfig {
            max_order_qty: 1_000,
            max_order_notional: 5_000_000,
            price_collar_bps: 1000,
            reference_price: 11_500,
        },
    );
    // 200 qty @ 11,550 ref -> PASS
    let risk_res = risk_engine.check_order("POD-42", 1, 99, true, 11_550, 200, 1_700_000_000_000);
    assert!(risk_res.is_ok());

    // -------------------------------------------------------------------------
    // Month 4: Strategy Pod Multiplexing
    // -------------------------------------------------------------------------
    use traffic_gateway::shield::multiplexer::StrategyPodMultiplexer;
    let mut mux = StrategyPodMultiplexer::new("GW-1");
    mux.register_pod("POD-42");
    let mapped_wire_id = mux.router.register_outbound_order(
        "POD-42",
        "CL-9901",
        "NVDA",
        200,
        11550,
        true,
        1_700_000_000_000,
    );
    assert!(mapped_wire_id.contains("POD-42"));

    // -------------------------------------------------------------------------
    // Month 5: Kill Switch Pipeline
    // -------------------------------------------------------------------------
    use traffic_gateway::killswitch::layers::KillSwitchEngine;
    let ks_engine = KillSwitchEngine::new();
    assert!(!ks_engine.is_active());

    // -------------------------------------------------------------------------
    // Month 6: Drop-Copy Reconciliation Engine Match
    // -------------------------------------------------------------------------
    let mut reconcile_engine = ReconciliationEngine::new(ReconcileConfig::default());
    reconcile_engine.register_internal_order("CL-9901", 42, "NVDA", 1, 200, 115.50, 1_700_000_000_000);
    let _ = reconcile_engine.record_internal_fill("CL-9901", 200, 115.50, 0, 1_700_000_000_100);

    let recon_outcome = reconcile_engine.ingest_drop_copy_report(&dc_report, 1_700_000_000_200);
    assert!(matches!(recon_outcome, ReconciliationOutcome::Matched { reconciled_qty: 200, .. }));
    assert_eq!(reconcile_engine.get_position("NVDA").unwrap().drift(), 0);
    assert!(!reconcile_engine.is_kill_switch_tripped());
}

// -----------------------------------------------------------------------------
// Regression tests added during verification
// -----------------------------------------------------------------------------

fn dc(exec_id: &str, cl: &str, sym: &str, side: u8, exec_type: char, last: u64, px: f64, cum: u64, leaves: u64) -> DropCopyExecutionReport {
    DropCopyExecutionReport {
        exec_id: exec_id.to_string(),
        order_id: format!("V-{}", cl),
        cl_ord_id: cl.to_string(),
        symbol: sym.to_string(),
        side,
        exec_type,
        ord_status: exec_type,
        last_qty: last,
        last_px: px,
        cum_qty: cum,
        leaves_qty: leaves,
        timestamp_ns: 0,
        venue: "TEST".to_string(),
    }
}

#[test]
fn test_verify_duplicate_exec_id_is_idempotent() {
    let mut e = ReconciliationEngine::new(ReconcileConfig::default());
    e.register_internal_order("A", 1, "AAPL", 1, 100, 150.0, 0);
    e.record_internal_fill("A", 100, 150.0, 0, 1).unwrap();
    let r = dc("EX-1", "A", "AAPL", 1, '2', 100, 150.0, 100, 0);
    assert!(matches!(e.ingest_drop_copy_report(&r, 2), ReconciliationOutcome::Matched { .. }));
    // Retransmitted 10 times: position must not move.
    for _ in 0..10 {
        assert!(matches!(e.ingest_drop_copy_report(&r, 3), ReconciliationOutcome::DuplicateExecId { .. }));
    }
    assert_eq!(e.get_position("AAPL").unwrap().drop_copy_net_pos, 100);
    assert_eq!(e.get_position("AAPL").unwrap().drift(), 0);
    assert_eq!(e.summary().duplicate_exec_ids_count, 10);
}

#[test]
fn test_verify_overfill_trips_kill_switch() {
    let mut e = ReconciliationEngine::new(ReconcileConfig::default());
    e.register_internal_order("A", 1, "AAPL", 1, 100, 150.0, 0);
    e.record_internal_fill("A", 100, 150.0, 0, 1).unwrap();
    e.ingest_drop_copy_report(&dc("EX-1", "A", "AAPL", 1, '2', 100, 150.0, 100, 0), 2);
    let out = e.ingest_drop_copy_report(&dc("EX-2", "A", "AAPL", 1, '2', 100, 150.0, 200, 0), 3);
    assert!(matches!(out, ReconciliationOutcome::Overfill { ordered_qty: 100, drop_copy_cum_qty: 200, .. }));
    assert!(e.is_kill_switch_tripped());
    assert_eq!(e.get_position("AAPL").unwrap().drop_copy_net_pos, 200, "overfill exposure is real");
}

#[test]
fn test_verify_cum_qty_gap_books_missing_exposure() {
    let mut e = ReconciliationEngine::new(ReconcileConfig::default());
    e.register_internal_order("A", 1, "AAPL", 1, 100, 150.0, 0);
    e.record_internal_fill("A", 30, 150.0, 70, 1).unwrap();
    // We never saw the 10- and 20-share drop-copy reports; venue now reports cum=30.
    let out = e.ingest_drop_copy_report(&dc("EX-3", "A", "AAPL", 1, '1', 10, 150.0, 30, 70), 2);
    assert!(matches!(out, ReconciliationOutcome::CumQtyGap { expected_cum_qty: 10, reported_cum_qty: 30, .. }));
    assert_eq!(e.get_position("AAPL").unwrap().drop_copy_net_pos, 30);
    assert_eq!(e.get_position("AAPL").unwrap().drift(), 0);
}

#[test]
fn test_verify_price_deviation_still_moves_position() {
    let mut e = ReconciliationEngine::new(ReconcileConfig::default());
    e.register_internal_order("A", 1, "TSLA", 1, 100, 100.0, 0);
    e.record_internal_fill("A", 100, 100.0, 0, 1).unwrap();
    let out = e.ingest_drop_copy_report(&dc("EX-1", "A", "TSLA", 1, '2', 100, 110.0, 100, 0), 2);
    assert!(matches!(out, ReconciliationOutcome::PriceDeviation { .. }));
    assert_eq!(e.get_position("TSLA").unwrap().drift(), 0, "fill at a bad price is still a fill");
}

#[test]
fn test_verify_fill_with_cancelled_ord_status_is_not_dropped() {
    // IOC partial: ExecType=F (trade) with OrdStatus=4 (remainder cancelled).
    let mut e = ReconciliationEngine::new(ReconcileConfig::default());
    e.register_internal_order("A", 1, "AAPL", 1, 100, 150.0, 0);
    e.record_internal_fill("A", 40, 150.0, 0, 1).unwrap();
    let mut r = dc("EX-1", "A", "AAPL", 1, 'F', 40, 150.0, 40, 0);
    r.ord_status = '4';
    assert!(matches!(e.ingest_drop_copy_report(&r, 2), ReconciliationOutcome::Matched { reconciled_qty: 40, .. }));
    assert_eq!(e.get_position("AAPL").unwrap().drop_copy_net_pos, 40);
}

#[test]
fn test_verify_notional_drift_threshold_is_enforced() {
    let cfg = ReconcileConfig {
        max_drift_shares: 1_000_000,
        max_drift_notional_usd: 10_000.0,
        max_drift_duration: Duration::from_millis(100),
        ..Default::default()
    };
    let mut e = ReconciliationEngine::new(cfg);
    e.register_internal_order("A", 1, "BRK", 1, 10, 5_000.0, 0);
    e.record_internal_fill("A", 10, 5_000.0, 0, 0).unwrap(); // $50k internal, 0 on drop-copy
    assert!(!e.check_drift_timeouts(0));
    assert!(e.check_drift_timeouts(150_000_000), "10 shares x $5,000 = $50k > $10k limit");
}

#[test]
fn test_verify_empty_admin_token_never_authenticates() {
    let cp = ControlPlaneState::new("");
    let mut h = HashMap::new();
    h.insert("authorization".to_string(), "Bearer ".to_string());
    assert_eq!(cp.handle_request("POST", "/api/v1/killswitch/trip", &h, "").status_code, 401);
    h.insert("authorization".to_string(), "".to_string());
    assert_eq!(cp.handle_request("POST", "/api/v1/killswitch/trip", &h, "").status_code, 401);
}

#[test]
fn test_verify_risk_headroom_is_reported_not_hardcoded() {
    use traffic_gateway::admin::control::RiskHeadroomSnapshot;
    let cp = ControlPlaneState::new("t");
    let none = HashMap::new();
    assert_eq!(cp.handle_request("GET", "/api/v1/risk/headroom", &none, "").status_code, 503);
    cp.update_risk_headroom(RiskHeadroomSnapshot {
        max_notional_single_order: 1.0,
        gross_daily_credit_limit: 2.0,
        utilized_daily_credit: 0.5,
        available_daily_credit: 1.5,
        mifid_otr_ratio: 3.0,
        mifid_otr_limit: 10.0,
        gcra_tokens_remaining: 7,
    });
    let r = cp.handle_request("GET", "/api/v1/risk/headroom", &none, "");
    assert_eq!(r.status_code, 200);
    assert!(r.body.contains("\"gcra_tokens_remaining\":7"));
    // Reproducer captures real recorded frames, not a canned one.
    cp.record_wire_frame("8=FIX.4.4|9=5|35=0|10=000|");
    let mut auth = HashMap::new();
    auth.insert("authorization".to_string(), "Bearer t".to_string());
    cp.handle_request("POST", "/api/v1/killswitch/trip", &auth, "x");
    let rep = cp.handle_request("GET", "/api/v1/reproducer/export", &auth, "");
    assert!(rep.body.contains("35=0"));
    assert!(!rep.body.contains("Emergency Shutdown"));
}
