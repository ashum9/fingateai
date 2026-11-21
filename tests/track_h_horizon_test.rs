//! Track H (Horizon H1–H5): Mathematical & Adversarial Verification Suite.

use std::sync::atomic::Ordering;

use traffic_gateway::horizon::hawkes_shield::{HawkesToxicFlowShield, ToxicityRegime};
use traffic_gateway::horizon::nano_policy_vm::{
    compile_policy_dsl, OpCode, PolicyEvalContext, PolicyInstr, PolicyVerdict,
    VerifiedPolicyProgram, VerifyError,
};
use traffic_gateway::horizon::oblivious_vault::{HomomorphicCommitment, ObliviousTelemetryVault};
use traffic_gateway::horizon::relativistic_guard::{
    HybridLogicalClock, RelativisticRaceGuard, RelativisticVerdict, VENUE_CME_AURORA,
    VENUE_NASDAQ_NY4,
};
use traffic_gateway::horizon::threshold_quorum::{
    shamir_reconstruct_zero_alloc, QuorumAuthError, ThresholdQuorumGuard,
};

// =========================================================================
// H1: Formally Terminating Nanosecond Risk Policy Bytecode VM
// =========================================================================
#[test]
fn test_h1_nano_policy_vm_dsl_compile_verify_and_execute() {
    let dsl = r#"
        # Live hot-swappable institutional & AI safety policy
        REJECT 101 IF notional > 5000000 AND entropy < 8000
        REJECT 102 IF hawkes > 120000 AND vpin > 7000
        REJECT 103 IF span < -250000
        REJECT 104 IF qty > 1000
    "#;
    let prog = compile_policy_dsl(42, dsl).expect("valid policy DSL");
    assert_eq!(prog.len, 4);

    // 1. Clean order passes all rules
    let ok_ctx = PolicyEvalContext {
        price: 58_000,
        qty: 50,
        notional: 2_900_000,
        net_delta_e4: 250_000,
        span_worst: -50_000,
        entropy_e4: 35_000,
        hawkes_e4: 20_000,
        vpin_e4: 2_000,
    };
    assert_eq!(prog.execute(&ok_ctx), PolicyVerdict::Allow);

    // 2. Large order during AI entropy collapse -> REJECT(101)
    let ai_ctx = PolicyEvalContext {
        notional: 8_000_000,
        entropy_e4: 3_000,
        ..ok_ctx
    };
    assert_eq!(prog.execute(&ai_ctx), PolicyVerdict::Reject { code: 101, pc: 0 });

    // 3. Supercritical Hawkes + VPIN toxic sweep -> REJECT(102)
    let tox_ctx = PolicyEvalContext {
        hawkes_e4: 150_000,
        vpin_e4: 8_200,
        ..ok_ctx
    };
    assert_eq!(prog.execute(&tox_ctx), PolicyVerdict::Reject { code: 102, pc: 1 });

    // 4. Static verifier MUST reject out-of-bounds register index
    let bad_ins = [PolicyInstr {
        op: OpCode::RejectIfGtImm,
        src_a: 9, // invalid! only r0..r7 exist
        ..Default::default()
    }];
    assert_eq!(
        VerifiedPolicyProgram::verify_and_seal(1, &bad_ins).unwrap_err(),
        VerifyError::InvalidRegister { pc: 0, reg: 9 }
    );
}

// =========================================================================
// H2: Asymmetric 1-of-N Trip / 3-of-5 Shamir Secret Sharing over F_{2^61 - 1}
// =========================================================================
#[test]
fn test_h2_asymmetric_threshold_quorum_3_of_5_shamir_mersenne_p61() {
    let secret: u64 = 0x1A2B_3C4D_5E6F_7788; // < 2^61 - 1
    let salt = [0x5Au8; 32];
    let (guard, shares) = ThresholdQuorumGuard::provision(secret, 3, 5, salt);
    assert_eq!(shares.len(), 5);

    // 1. Verify ALL C(5,3) = 10 distinct 3-of-5 subsets reconstruct the EXACT secret!
    let mut combos = 0usize;
    for i in 0..5 {
        for j in (i + 1)..5 {
            for k in (j + 1)..5 {
                let rec = shamir_reconstruct_zero_alloc(&[shares[i], shares[j], shares[k]]).unwrap();
                assert_eq!(rec, secret);
                combos += 1;
            }
        }
    }
    assert_eq!(combos, 10);

    // 2. 1-of-5 instant emergency halt
    guard.trip_emergency_halt_1_of_n();
    assert!(guard.kill_switch_active.load(Ordering::SeqCst));

    // 3. 2-of-5 insiders CANNOT disarm -> InsufficientShares
    assert_eq!(
        guard.authorize_disarm_m_of_n(&shares[0..2], 1),
        Err(QuorumAuthError::InsufficientShares { provided: 2, required: 3 })
    );
    assert!(guard.kill_switch_active.load(Ordering::SeqCst));

    // 4. Duplicate share attack -> InvalidOrDuplicateShares
    assert_eq!(
        guard.authorize_disarm_m_of_n(&[shares[0], shares[0], shares[1]], 1),
        Err(QuorumAuthError::InvalidOrDuplicateShares)
    );

    // 5. Tampered 3rd share -> SecretVerificationFailed
    let mut forged = shares[2];
    forged.y_value ^= 1;
    assert_eq!(
        guard.authorize_disarm_m_of_n(&[shares[0], shares[1], forged], 1),
        Err(QuorumAuthError::SecretVerificationFailed)
    );

    // 6. Genuine 3-of-5 quorum disarms cleanly and increments anti-replay nonce 1 -> 2!
    let next_nonce = guard
        .authorize_disarm_m_of_n(&[shares[0], shares[2], shares[4]], 1)
        .expect("3-of-5 quorum must disarm");
    assert_eq!(next_nonce, 2);
    assert!(!guard.kill_switch_active.load(Ordering::SeqCst));

    // 7. Replaying old nonce 1 after a new trip MUST fail -> ReplayNonceMismatch!
    guard.trip_emergency_halt_1_of_n();
    assert_eq!(
        guard.authorize_disarm_m_of_n(&[shares[1], shares[3], shares[4]], 1),
        Err(QuorumAuthError::ReplayNonceMismatch)
    );
}

// =========================================================================
// H3: Inline Hawkes Self-Exciting Cascade + VPIN Toxicity Microstructure Shield
// =========================================================================
#[test]
fn test_h3_hawkes_supercritical_cascade_and_vpin_toxic_sweep() {
    // 1. Spaced balanced flow -> stays Calm
    let mut calm = HawkesToxicFlowShield::default();
    let mut t = 1_000_000_000u64;
    for i in 0..50u64 {
        t += 20_000_000; // 20 ms apart -> full exponential decay between events
        let r = calm.observe_flow(t, i % 2 == 0, 50);
        assert_eq!(r, ToxicityRegime::Calm);
    }

    // 2. Microburst self-exciting cascade (events every 10 us -> intensity explodes past 12x!)
    let mut burst = HawkesToxicFlowShield::default();
    let mut tb = 1_000_000_000u64;
    let mut hit_cascade = false;
    for _ in 0..30 {
        tb += 10_000; // 10 us spacing
        if let ToxicityRegime::SupercriticalCascade { intensity_e4, .. } =
            burst.observe_flow(tb, true, 10)
        {
            assert!(intensity_e4 >= 120_000);
            hit_cascade = true;
            break;
        }
    }
    assert!(hit_cascade, "microburst must trigger Hawkes SupercriticalCascade");

    // 3. Slow one-sided informed sweep (100% buys, 50ms spaced -> low Hawkes but VPIN = 1.00!)
    let mut vpin_test = HawkesToxicFlowShield::default();
    let mut tv = 1_000_000_000u64;
    let mut hit_vpin = false;
    for _ in 0..10 {
        tv += 50_000_000; // 50 ms apart -> Hawkes decays fully
        if let ToxicityRegime::SupercriticalCascade { vpin_e4, .. } =
            vpin_test.observe_flow(tv, true, 100)
        {
            assert!(vpin_e4 >= 7_500);
            hit_vpin = true;
            break;
        }
    }
    assert!(hit_vpin, "one-sided sweep must trigger VPIN SupercriticalCascade");
}

// =========================================================================
// H4: Speed-of-Light Light-Cone Causality + HLC + Cross-Venue Global STP
// =========================================================================
#[test]
fn test_h4_relativistic_light_cone_causality_hlc_and_cross_venue_stp() {
    let mut guard = RelativisticRaceGuard::with_global_exchange_topology(20_000_000); // 20 ms max excess age
    let origin_ns = 1_000_000_000u64;
    let remote_hlc = HybridLogicalClock::pack(1_000_000, 5);

    // 1. Faster-than-light spoofed timestamp (NY4 -> CME Aurora in 1.0 ms < 3.94 ms speed of light!)
    let ftl = guard.check_cross_venue_order(
        1,
        VENUE_NASDAQ_NY4,
        VENUE_CME_AURORA,
        origin_ns,
        origin_ns + 1_000_000, // 1 ms impossible!
        remote_hlc,
        true,
        58_200,
    );
    assert!(matches!(ftl, RelativisticVerdict::LightConeViolation { .. }));

    // 2. Stale cross-venue quote (50 ms transit > 3.94 ms light + 20 ms freshness horizon)
    let stale = guard.check_cross_venue_order(
        1,
        VENUE_NASDAQ_NY4,
        VENUE_CME_AURORA,
        origin_ns,
        origin_ns + 50_000_000,
        remote_hlc,
        true,
        58_200,
    );
    assert!(matches!(stale, RelativisticVerdict::StaleCrossVenueQuote { .. }));

    // 3. Valid causal microwave transit (5.0 ms > 3.94 ms, excess 1.06 ms < 20 ms) -> CausalAndClean!
    let ok = guard.check_cross_venue_order(
        1,
        VENUE_NASDAQ_NY4,
        VENUE_CME_AURORA,
        origin_ns,
        origin_ns + 5_000_000,
        remote_hlc,
        true,
        58_200,
    );
    assert!(matches!(ok, RelativisticVerdict::CausalAndClean { .. }));

    // 4. Register resting Sell on CME Aurora @ 58,200 -> crossing Buy on Nasdaq @ 58,200 blocked!
    guard.register_resting_quote(1, VENUE_CME_AURORA, false, 58_200);
    let wash = guard.check_cross_venue_order(
        1,
        VENUE_NASDAQ_NY4,
        VENUE_NASDAQ_NY4,
        origin_ns,
        origin_ns + 5_000,
        remote_hlc,
        true,
        58_200,
    );
    assert_eq!(
        wash,
        RelativisticVerdict::GlobalCrossVenueSelfTrade {
            conflicting_venues_mask: 1 << VENUE_CME_AURORA
        }
    );
}

// =========================================================================
// H5: Alpha-Preserving Homomorphic Exposure Commitments & Inline DP Telemetry
// =========================================================================
#[test]
fn test_h5_oblivious_homomorphic_exposure_audit_and_dp_privacy() {
    let mut vault = ObliviousTelemetryVault::new(0x9876_5432_10AB_CDEF);
    let mut external_auditor_sum = HomomorphicCommitment { value: 0 };
    let mut expected_total = 0u64;

    // 1,000 hidden orders: external auditor ONLY receives opaque commitments C_i (never individual notionals!)
    for i in 1..=1_000u64 {
        let notional = 10_000 + (i * 777);
        let c_i = vault.commit_hidden_order(notional);
        external_auditor_sum = external_auditor_sum.homomorphic_add(c_i);
        expected_total += notional;
    }

    assert_eq!(vault.total_exposure_sum, expected_total);
    assert_eq!(external_auditor_sum, vault.aggregate_commitment);

    // External auditor proves total exposure matches sum of all 1,000 hidden trades!
    assert!(ObliviousTelemetryVault::verify_aggregate_audit(
        external_auditor_sum,
        vault.total_exposure_sum,
        vault.total_blinding_sum,
    ));

    // If desk tries to under-report total exposure by even $1 -> cryptographic audit REJECTS!
    assert!(!ObliviousTelemetryVault::verify_aggregate_audit(
        external_auditor_sum,
        vault.total_exposure_sum - 1,
        vault.total_blinding_sum,
    ));

    // Verify inline discrete-Laplace epsilon-DP produces bounded centered perturbations
    let mut sum_err: i128 = 0;
    for _ in 0..10_000 {
        let noisy = vault.privatize_metric_dp(1_000_000, 1_000);
        sum_err += (noisy - 1_000_000) as i128;
    }
    let mean_err = (sum_err as f64) / 10_000.0;
    assert!(mean_err.abs() < 200.0, "DP noise must be zero-mean centered (got {})", mean_err);
}
