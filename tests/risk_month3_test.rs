//! Month 3 Comprehensive Integration Test Suite (`tests/risk_month3_test.rs`).

use traffic_gateway::frontier::merkle_proof::InlineMerkleProofEngine;
use traffic_gateway::horizon::relativistic_guard::HybridLogicalClock;
use traffic_gateway::protocol::{NormalizedOrderEvent, SIDE_BUY};
use traffic_gateway::risk::audit::{ComplianceEvidencePack, InvariantAuditEntry};
use traffic_gateway::risk::engine::{
    compute_freeze_slice_plan, AccountRiskConfig, IndiaFoInstrumentGuard, InstrumentRiskConfig,
    MwplBanBitset, PreTradeRiskEngine, RiskRejectionReason,
};
use traffic_gateway::singularity::{
    DailyPreOpenLogoutConfig, SingularityConfig, SingularityRejectReason, UnifiedSingularityEngine,
};
use traffic_gateway::wal::{SyncMode, WriteAheadLog};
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
fn test_month3_gcra_sebi_10_ops_eleventh_order_reject() {
    let mut risk = PreTradeRiskEngine::new();
    // SEBI Circular 2025/0000013 10-OPS envelope:
    // tau = 100ms (10 orders/sec sustained), burst_limit = 900ms (burst capacity = 10 orders in 1s).
    risk.register_account(AccountRiskConfig {
        account_id: "SEBI_ALGO_10OPS".to_string(),
        trading_group_id: 10,
        gross_credit_limit: 100_000_000,
        gcra_tau_ns: 100_000_000,         // 100 ms
        gcra_burst_limit_ns: 900_000_000, // 9 * tau => allows 10 orders within 1s, rejects 11th
    });
    risk.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 10_000,
            max_order_notional: 10_000_000,
            price_collar_bps: 0,
            reference_price: 24_000,
        },
    );

    let t0 = 10_000_000_000u64;
    // Orders 1..=10 spread over 90ms (all inside the first second) -> all 10 must pass
    for i in 0..10u64 {
        let now_ns = t0 + i * 10_000_000; // +0ms .. +90ms
        assert!(
            risk.check_order("SEBI_ALGO_10OPS", 1000 + i, 1, true, 24_000, 1, now_ns)
                .is_ok(),
            "order {} of 10 should pass SEBI 10-OPS GCRA",
            i + 1
        );
    }

    // 11th order at +95ms (still within 1s burst envelope) -> MUST be rejected with retry_after_ns == 5ms
    let rej = risk.check_order("SEBI_ALGO_10OPS", 1010, 1, true, 24_000, 1, t0 + 95_000_000);
    assert_eq!(
        rej,
        Err(RiskRejectionReason::GcraRateLimitExceeded {
            retry_after_ns: 5_000_000
        })
    );

    // At +100ms (exactly 1 tau elapsed), the next order is admitted cleanly
    assert!(risk
        .check_order("SEBI_ALGO_10OPS", 1011, 1, true, 24_000, 1, t0 + 100_000_000)
        .is_ok());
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
    assert!(md.contains("SEBI Circular SEBI/HO/MIRSD/MIRSD-PoD/P/CIR/2025/0000013"));
    assert!(md.contains("VERIFIED_COMPLIANT"));
    assert!(pack.audit_integrity_hash.starts_with("SHA256:"));
    assert_eq!(pack.audit_integrity_hash.len(), "SHA256:".len() + 64);
    assert!(pack.verify_integrity().is_ok());
}

#[test]
fn test_month3_live_wal_and_merkle_compliance_evidence_pack_and_tamper_detection() {
    let dir = std::env::temp_dir().join(format!(
        "fingate_sebi_audit_pack_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("sebi_live.wal");
    let json_path = dir.join("sebi_evidence_pack.json");

    // 1. Write real order records to WAL and commit matching leaves into InlineMerkleProofEngine
    let mut wal = WriteAheadLog::open(&wal_path, SyncMode::None).unwrap();
    let mut merkle = InlineMerkleProofEngine::new(0x5E81_2025_0000_0013);
    for seq in 1..=10u64 {
        let payload = format!(
            "8=FIX.4.4|35=D|34={}|11=NSE-ORD-{}|55=NIFTY25FEB|38=75|44=24150|1001=ALGO-NIFTY-ARB-01|",
            seq, seq
        );
        let ts_ns = 1_738_627_200_000_000_000u64 + seq * 100_000_000;
        wal.append(seq, ts_ns, 0x0001, payload.as_bytes()).unwrap();
        merkle.commit_order_inline(
            ts_ns,
            0xA000 + seq,
            24_150,
            75,
            95_000_000,
            -12_000,
            0,
            0xFF,
            0,
        );
    }
    wal.flush().unwrap();
    drop(wal);

    // 2. Build live ComplianceEvidencePack directly from MmapWalReplayer + HW SHA-256 Merkle root
    let extra = vec![InvariantAuditEntry::from_counts(
        "SEBI-10OPS-03",
        "SEBI Circular 2025/0000013 10-OPS & AlgoID Gate",
        "Verified 10 valid orders admitted and 11th order blocked per AlgoID within 1,000ms",
        11,
        0,
    )];
    let pack = ComplianceEvidencePack::from_live_wal_and_merkle(
        "41580b8",
        "traffic_gateway",
        &wal_path,
        &mut merkle,
        extra,
    )
    .unwrap();

    assert_ne!(pack.generated_at_utc, "2026-11-08T15:45:00Z");
    assert!(pack.generated_at_utc.ends_with('Z'));
    assert!(pack.audit_integrity_hash.starts_with("SHA256:"));
    assert_eq!(pack.audit_integrity_hash.len(), "SHA256:".len() + 64);
    assert!(pack.verify_integrity().is_ok());

    let wal_ev = pack.wal_evidence.as_ref().expect("wal_evidence missing");
    assert_eq!(wal_ev.records_verified, 10);
    assert_eq!(wal_ev.order_records_counted, 10);
    assert_eq!(wal_ev.first_seq, 1);
    assert_eq!(wal_ev.last_seq, 10);
    assert_eq!(wal_ev.trailing_corrupt_bytes, 0);
    assert!(wal_ev.crc_and_chain_verified);

    let merkle_ev = pack
        .merkle_evidence
        .as_ref()
        .expect("merkle_evidence missing");
    assert_eq!(merkle_ev.orders_committed, 10);
    assert_eq!(merkle_ev.blocks_sealed, 1);
    assert_eq!(merkle_ev.latest_sealed_root_sha256_hex.len(), 64);
    assert_ne!(
        merkle_ev.latest_sealed_root_sha256_hex,
        "0".repeat(64)
    );

    // 3. Export to JSON, reload and verify intact pack passes
    pack.save_json(&json_path).unwrap();
    let exported_json = std::fs::read_to_string(&json_path).unwrap();
    println!("{}", exported_json);
    let verified = ComplianceEvidencePack::from_json_verified(&exported_json).unwrap();
    assert_eq!(verified.pack_id, pack.pack_id);
    assert_eq!(verified.audit_integrity_hash, pack.audit_integrity_hash);

    // 4. Tamper with exported JSON (alter order_records_counted 10 -> 9) -> MUST fail SHA-256 verification!
    let tampered_json = exported_json.replacen(
        "\"order_records_counted\": 10",
        "\"order_records_counted\": 9",
        1,
    );
    assert_ne!(tampered_json, exported_json);
    assert!(
        ComplianceEvidencePack::from_json_verified(&tampered_json).is_err(),
        "tampered ComplianceEvidencePack JSON must fail SHA-256 integrity verification"
    );

    // 5. Verify dynamic conformance rate drops below 100% when an invariant records a violation
    let mut merkle2 = InlineMerkleProofEngine::new(0x5E81_2025_0000_0013);
    merkle2.commit_order_inline(1_738_627_200_000_000_000, 1, 24_150, 75, 100, 0, 0, 0xFF, 0);
    let degraded = ComplianceEvidencePack::from_live_wal_and_merkle(
        "41580b8",
        "traffic_gateway",
        &wal_path,
        &mut merkle2,
        vec![InvariantAuditEntry::from_counts(
            "SEBI-DRIFT-04",
            "Drop-Copy Drift Test",
            "Synthetic 1 violation out of 10 checks",
            10,
            1,
        )],
    )
    .unwrap();
    assert!(degraded.overall_conformance_rate_pct < 100.0);
    assert_eq!(degraded.invariant_results[2].status, "VIOLATION_DETECTED");
    assert!(degraded.verify_integrity().is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_month3_india_fo_guardrails_freeze_mwpl_lpp_and_daily_preopen_logout() {
    let mut risk = PreTradeRiskEngine::new();
    risk.register_account(AccountRiskConfig {
        account_id: "NSE_FO_DESK".to_string(),
        trading_group_id: 7,
        gross_credit_limit: 500_000_000,
        gcra_tau_ns: 0,
        gcra_burst_limit_ns: 1_000_000_000,
    });
    // Symbol 50 = NIFTY Fut (freeze_qty = 1800, LPP ref = 24,000 ±2% = [23,520..24,480], exec range [23,000..25,000])
    risk.register_instrument(
        50,
        InstrumentRiskConfig {
            max_order_qty: 10_000,
            max_order_notional: 500_000_000,
            price_collar_bps: 1_000, // +/- 10%
            reference_price: 24_000,
        },
    );
    risk.register_india_fo_guard(
        50,
        IndiaFoInstrumentGuard {
            freeze_qty: 1_800,
            allow_freeze_split: true,
            lpp_reference_price: 24_000,
            lpp_band_bps: 200, // +/- 2% => [23,520 ..= 24,480]
            exec_range_min_price: 23_000,
            exec_range_max_price: 25_000,
        },
    );

    // 1. Freeze quantity check + deterministic zero-alloc slice plan
    assert_eq!(
        risk.check_order("NSE_FO_DESK", 1, 50, true, 24_000, 3_750, 1_000),
        Err(RiskRejectionReason::FreezeQuantityExceeded {
            freeze_qty: 1_800,
            requested: 3_750,
            allow_split: true,
        })
    );
    assert_eq!(compute_freeze_slice_plan(3_750, 1_800), (2, 150));

    // 2. LPP / Execution-range band check (within wide 10% collar, outside tighter 2% LPP band)
    assert_eq!(
        risk.check_order("NSE_FO_DESK", 2, 50, true, 24_600, 75, 2_000),
        Err(RiskRejectionReason::LppExecutionRangeBreached {
            order_price: 24_600,
            min_allowed: 23_520,
            max_allowed: 24_480,
        })
    );
    // Hot-update LPP LTP reference to 24,500 -> 24,600 now passes!
    risk.update_lpp_reference_price(50, 24_500);
    assert!(risk
        .check_order("NSE_FO_DESK", 3, 50, true, 24_600, 75, 3_000)
        .is_ok());
    // Hard execution-range ceiling (25,000) still caps orders even if LPP moves up
    risk.update_lpp_reference_price(50, 24_900);
    assert!(matches!(
        risk.check_order("NSE_FO_DESK", 4, 50, true, 25_050, 75, 4_000),
        Err(RiskRejectionReason::LppExecutionRangeBreached {
            order_price: 25_050,
            max_allowed: 25_000,
            ..
        })
    ));

    // 3. Hot-swappable MWPL F&O ban-list via ArcSwap<MwplBanBitset>
    let ban_handle = risk.mwpl_ban_list_handle();
    ban_handle.store(std::sync::Arc::new(MwplBanBitset::from_banned_symbols(
        1,
        &[50],
    )));
    assert_eq!(
        risk.check_order("NSE_FO_DESK", 5, 50, true, 24_900, 75, 5_000),
        Err(RiskRejectionReason::MwplBanListActive { symbol_id: 50 })
    );
    // Hot-swap symbol 50 off the MWPL ban list -> immediately permitted again
    ban_handle.store(std::sync::Arc::new(MwplBanBitset::from_banned_symbols(
        2,
        &[],
    )));
    assert!(risk
        .check_order("NSE_FO_DESK", 6, 50, true, 24_900, 75, 6_000)
        .is_ok());

    // 4. Configurable daily forced pre-open session logout hook inside UnifiedSingularityEngine
    let dir = std::env::temp_dir().join(format!("fingate_daily_logout_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = SingularityConfig::default_for_paths(
        dir.join("daily.wal"),
        dir.join("daily.bb"),
        0x1234_5678,
        "",
    );
    cfg.daily_preopen_logout = DailyPreOpenLogoutConfig {
        enabled: true,
        cutoff_utc_secs_of_day: 11_700, // 03:15:00 UTC == 08:45:00 IST
    };
    let (mut engine, _shares) = UnifiedSingularityEngine::initialize_with_config(cfg).unwrap();
    let day0 = 20_123u64;
    engine.complete_daily_reauthentication(day0);

    let mut hook_fired_day = None;
    // Before next day's cutoff (03:14:59 UTC on day0 + 1) -> does not trip
    assert!(!engine.evaluate_daily_preopen_logout((day0 + 1) * 86_400 + 11_699, |d| {
        hook_fired_day = Some(d);
    }));
    assert!(!engine.session_logout_required);
    assert_eq!(hook_fired_day, None);

    // At 03:15:00 UTC (08:45:00 IST) on day0 + 1 -> forced pre-open logout fires!
    assert!(engine.evaluate_daily_preopen_logout((day0 + 1) * 86_400 + 11_700, |d| {
        hook_fired_day = Some(d);
    }));
    assert_eq!(hook_fired_day, Some(day0 + 1));
    assert!(engine.session_logout_required);
    assert_eq!(engine.forced_daily_logouts, 1);

    let ord = NormalizedOrderEvent {
        cl_ord_id_hash: 77_001,
        orig_cl_ord_id_hash: 0,
        price_ticks: 58_000,
        qty: 10,
        algo_id_hash: 1,
        ingress_tsc: 1_005_000_000,
        account_slot: 0,
        symbol_slot: 1,
        pod_slot: 0,
        side: SIDE_BUY,
        action: 0,
        protocol_id: 2,
        flags: 0,
        _pad: [0; 6],
    };
    let rej_dec = engine.process_order_inline(
        &ord,
        1_000_000_000,
        1_005_000_000,
        HybridLogicalClock::pack(1_000_000, 1),
        false,
    );
    assert!(!rej_dec.approved);
    assert_eq!(
        rej_dec.reject_reason,
        Some(SingularityRejectReason::DailySessionLogoutRequired)
    );

    // After fresh daily re-authentication for day0 + 1 -> orders flow cleanly again!
    engine.complete_daily_reauthentication(day0 + 1);
    let ok_dec = engine.process_order_inline(
        &ord,
        1_000_000_000,
        1_006_000_000,
        HybridLogicalClock::pack(1_000_000, 2),
        false,
    );
    assert!(ok_dec.approved);

    let _ = engine.wal.shutdown_and_sync();
    let _ = std::fs::remove_dir_all(&dir);
}
