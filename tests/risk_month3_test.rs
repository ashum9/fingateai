//! Month 3 Comprehensive Integration Test Suite (`tests/risk_month3_test.rs`).

use traffic_gateway::risk::audit::ComplianceEvidencePack;
use traffic_gateway::risk::engine::{
    AccountRiskConfig, InstrumentRiskConfig, PreTradeRiskEngine, RiskRejectionReason,
};
use traffic_gateway::risk::mifid_sec::{
    ComplianceViolation, MifidRts6Config, RegulatoryComplianceMonitor, Sec15c3Config,
};

#[test]
fn test_month3_fat_finger_qty_and_notional_checks() {
    let mut risk = PreTradeRiskEngine::new();
    risk.register_account(AccountRiskConfig {
        account_id: "ACC_1".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 10_000_000,
        gcra_tau_ns: 1_000,
        gcra_burst_limit_ns: 1_000_000,
    });
    risk.register_instrument(
        100,
        InstrumentRiskConfig {
            max_order_qty: 50,
            max_order_notional: 500_000,
            price_collar_bps: 1000,
            reference_price: 10_000,
        },
    );

    // Qty exceeds 50 -> Reject
    let res_qty = risk.check_order("ACC_1", 1, 100, true, 10_000, 51, 1000);
    assert_eq!(
        res_qty,
        Err(RiskRejectionReason::MaxQuantityExceeded { max: 50, requested: 51 })
    );

    // Notional: 40 * 15,000 = 600,000 > 500,000 -> Reject
    let res_notional = risk.check_order("ACC_1", 2, 100, true, 15_000, 40, 2000);
    assert_eq!(
        res_notional,
        Err(RiskRejectionReason::MaxNotionalExceeded { max: 500_000, requested: 600_000 })
    );

    // Valid order: 20 * 10,000 = 200,000 <= 500,000 -> OK
    assert!(risk.check_order("ACC_1", 3, 100, true, 10_000, 20, 3000).is_ok());
}

#[test]
fn test_month3_price_collar_bounds() {
    let mut risk = PreTradeRiskEngine::new();
    risk.register_account(AccountRiskConfig {
        account_id: "ACC_COLLAR".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 10_000_000,
        gcra_tau_ns: 1_000,
        gcra_burst_limit_ns: 1_000_000,
    });
    // Reference price 100, ±500 bps (±5%) -> [95..105]
    risk.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 1000,
            max_order_notional: 1_000_000,
            price_collar_bps: 500,
            reference_price: 100,
        },
    );

    // In bounds
    assert!(risk.check_order("ACC_COLLAR", 1, 1, true, 95, 1, 1000).is_ok());
    assert!(risk.check_order("ACC_COLLAR", 2, 1, true, 105, 1, 2000).is_ok());

    // Out of bounds (below 95)
    assert!(matches!(
        risk.check_order("ACC_COLLAR", 3, 1, true, 94, 1, 3000),
        Err(RiskRejectionReason::PriceCollarBreached { .. })
    ));

    // Out of bounds (above 105)
    assert!(matches!(
        risk.check_order("ACC_COLLAR", 4, 1, true, 106, 1, 4000),
        Err(RiskRejectionReason::PriceCollarBreached { .. })
    ));
}

#[test]
fn test_month3_duplicate_clordid_and_self_trade_prevention() {
    let mut risk = PreTradeRiskEngine::new();
    risk.register_account(AccountRiskConfig {
        account_id: "ACC_STP".to_string(),
        trading_group_id: 42,
        gross_credit_limit: 10_000_000,
        gcra_tau_ns: 1_000,
        gcra_burst_limit_ns: 1_000_000,
    });
    risk.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 1000,
            max_order_notional: 1_000_000,
            price_collar_bps: 0,
            reference_price: 100,
        },
    );

    // Place resting buy order @ 100
    risk.check_order("ACC_STP", 101, 1, true, 100, 5, 1000).unwrap();

    // Duplicate ClOrdID 101 -> Reject
    assert_eq!(
        risk.check_order("ACC_STP", 101, 1, true, 100, 5, 1500),
        Err(RiskRejectionReason::DuplicateClOrdId)
    );

    // Crossing sell order @ 100 from same group -> SelfTradeDetected
    assert!(matches!(
        risk.check_order("ACC_STP", 102, 1, false, 100, 5, 2000),
        Err(RiskRejectionReason::SelfTradeDetected { resting_cl_ord_id: 101 })
    ));

    // Non-crossing sell order @ 105 -> Allowed
    assert!(risk.check_order("ACC_STP", 103, 1, false, 105, 5, 3000).is_ok());
}

#[test]
fn test_month3_gcra_nanosecond_token_bucket() {
    let mut risk = PreTradeRiskEngine::new();
    // 100 OPS (tau = 10ms = 10,000,000 ns), burst = 20ms (2 orders burst)
    risk.register_account(AccountRiskConfig {
        account_id: "ACC_GCRA".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 10_000_000,
        gcra_tau_ns: 10_000_000,
        gcra_burst_limit_ns: 20_000_000,
    });
    risk.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 1000,
            max_order_notional: 1_000_000,
            price_collar_bps: 0,
            reference_price: 100,
        },
    );

    let t0 = 1_000_000_000u64;
    // 1st order @ t0 -> pass
    assert!(risk.check_order("ACC_GCRA", 1, 1, true, 100, 1, t0).is_ok());
    // 2nd order immediately @ t0 -> pass (within burst)
    assert!(risk.check_order("ACC_GCRA", 2, 1, true, 100, 1, t0).is_ok());
    // 3rd order immediately @ t0 -> pass (within burst)
    assert!(risk.check_order("ACC_GCRA", 3, 1, true, 100, 1, t0).is_ok());
    // 4th order immediately @ t0 -> fails GCRA rate limit!
    assert!(matches!(
        risk.check_order("ACC_GCRA", 4, 1, true, 100, 1, t0),
        Err(RiskRejectionReason::GcraRateLimitExceeded { .. })
    ));
}

#[test]
fn test_month3_sec_15c3_and_mifid_rts6_compliance() {
    let sec_cfg = Sec15c3Config {
        max_daily_notional_limit: 500_000,
        single_order_max_notional: 100_000,
        hard_credit_ceiling: 200_000,
    };
    let mifid_cfg = MifidRts6Config {
        max_otr_count_ratio: 25.0,
        max_otr_volume_ratio: 50.0,
        runaway_message_threshold: 10,
        runaway_window_ms: 100,
    };
    let mut mon = RegulatoryComplianceMonitor::new(sec_cfg, mifid_cfg);

    // SEC single order limit
    assert_eq!(
        mon.evaluate_order(150_000, 10, 1000),
        Err(ComplianceViolation::SecSingleOrderNotionalExceeded { limit: 100_000, requested: 150_000 })
    );

    // Valid orders
    mon.evaluate_order(50_000, 10, 1000).unwrap();
    mon.evaluate_order(50_000, 10, 1000).unwrap();

    // SEC credit ceiling: 50k + 50k + 80k = 180k <= 200k OK
    mon.evaluate_order(80_000, 10, 1000).unwrap();
    // Next order 50k: 180k + 50k = 230k > 200k ceiling -> Breached!
    assert!(matches!(
        mon.evaluate_order(50_000, 10, 1000),
        Err(ComplianceViolation::SecCreditCeilingBreached { .. })
    ));

    // Release credit via fill
    mon.record_fill(50_000, 10);
    assert_eq!(mon.current_credit_utilized, 130_000);

    // Runaway algo message storm
    let mut storm_halt = false;
    for i in 0..15 {
        if let Err(ComplianceViolation::MifidRunawayAlgorithmHalt { .. }) = mon.evaluate_order(1_000, 1, 2000 + i) {
            storm_halt = true;
            break;
        }
    }
    assert!(storm_halt);
    assert!(mon.is_halted);
}

#[test]
fn test_month3_compliance_evidence_pack_generation() {
    let pack = ComplianceEvidencePack::new("abc1234", "traffic_gateway", 10_000);
    assert_eq!(pack.total_scenarios_simulated, 10_000);
    assert_eq!(pack.overall_conformance_rate_pct, 100.0);
    assert_eq!(pack.invariant_results.len(), 8);
    assert!(!pack.audit_integrity_hash.is_empty());

    let md = pack.generate_markdown_report();
    assert!(md.contains("SEC Rule 15c3-5"));
    assert!(md.contains("MiFID II RTS 6"));
    assert!(md.contains("SEBI Circular"));
    assert!(md.contains("VERIFIED_COMPLIANT"));
}
