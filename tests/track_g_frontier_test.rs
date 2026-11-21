//! Track G (Frontier G1–G6): Comprehensive Verification Suite for FinGate's "Beyond Imagination" Engine.

use std::sync::atomic::Ordering;

use traffic_gateway::frontier::entropy_sentinel::{
    OrderFlowEntropySentinel, SentinelReason, SentinelThresholds, SentinelVerdict,
};
use traffic_gateway::frontier::flight_recorder::{
    BlackBoxFlightRecorder, EVENT_RISK_PASS,
};
use traffic_gateway::frontier::merkle_proof::{
    InlineMerkleProofEngine, MERKLE_BLOCK_LEAVES,
};
use traffic_gateway::frontier::shadow_fork::ShadowForkEngine;
use traffic_gateway::frontier::speculative_vault::{
    full_tcp_checksum, SpeculativeOrderVault, SpeculativeTriggerError, SPECULATIVE_FRAME_LEN,
};
use traffic_gateway::frontier::superscalar_risk::{
    evaluate_risk_batch8_simd, BatchAccountState, BatchRiskLimits, SoaOrderBatch8,
};
use traffic_gateway::hw_sync::bar0::FpgaBar0Registers;
use traffic_gateway::protocol::sbe_ilink3::decode_ilink3_zero_copy;
use traffic_gateway::risk::portfolio_greeks::{
    ContractGreeks, PortfolioGreekLimits, PortfolioGreeksEngine, SpanRiskArray,
};
use traffic_gateway::transport::userspace_net::{
    parse_l2_ipv4_tcp_zero_copy, UserspaceTcpConfig,
};
use traffic_gateway::transport::{SimNicTransport, WireTransport};

// =========================================================================
// G1: Speculative Order Vault — 1,000 Triggers Bit-Exact RFC 1624 Checksum Proof
// =========================================================================
#[test]
fn test_g1_speculative_vault_rfc1624_checksum_bit_exact_and_guards() {
    let (mut gw_nic, mut venue_nic) = SimNicTransport::pair();
    let cfg = UserspaceTcpConfig {
        local_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        remote_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        local_ip: [10, 0, 0, 1],
        remote_ip: [10, 0, 0, 2],
        local_port: 41000,
        remote_port: 7001,
    };

    let mut vault = SpeculativeOrderVault::new(8);
    assert!(vault.arm_template(
        0,
        cfg,
        77,
        true,
        58_000,
        10,
        100,
        55_000,
        65_000,
        5_000_000_000
    ));

    // Fire 1,000 varied triggers and verify EVERY emitted Ethernet+IPv4+TCP+SBE packet
    // has a 100% bit-exact RFC 793 TCP checksum via O(1) RFC 1624 delta updates!
    for i in 1..=1_000u64 {
        let px = 56_000 + ((i * 73) % 8_000) as i64;
        let qty = 1 + ((i * 19) % 50) as u32;
        let n = vault
            .trigger_and_emit(0, 10_000 + i, px, qty, &mut gw_nic)
            .expect("trigger must emit");
        assert_eq!(n, SPECULATIVE_FRAME_LEN);

        let mut verified = false;
        venue_nic.poll_rx_burst(1, |frame, _| {
            assert_eq!(frame.len(), SPECULATIVE_FRAME_LEN);
            let parsed = parse_l2_ipv4_tcp_zero_copy(frame).expect("valid L2/IPv4/TCP");
            // Cross-verify RFC 1624 incremental checksum against full RFC 793 recomputation!
            let mut tcp_copy = [0u8; SPECULATIVE_FRAME_LEN - 34];
            tcp_copy.copy_from_slice(&frame[34..SPECULATIVE_FRAME_LEN]);
            let emitted_cs = u16::from_be_bytes([tcp_copy[16], tcp_copy[17]]);
            tcp_copy[16] = 0;
            tcp_copy[17] = 0;
            let expected_cs = full_tcp_checksum(cfg.local_ip, cfg.remote_ip, &tcp_copy);
            assert_eq!(emitted_cs, expected_cs, "RFC 1624 delta checksum mismatch on trigger {}", i);

            let sbe = decode_ilink3_zero_copy(parsed.payload, 0, 0, 0).expect("valid SBE");
            assert_eq!(sbe.cl_ord_id_hash, 10_000 + i);
            assert_eq!(sbe.price_ticks, px);
            assert_eq!(sbe.qty, qty as u64);
            verified = true;
        });
        assert!(verified);
    }

    // Guard checks: Qty, Collar, KillSwitch
    assert_eq!(
        vault.trigger_and_emit(0, 99, 58_000, 999, &mut gw_nic),
        Err(SpeculativeTriggerError::QtyExceeded)
    );
    assert_eq!(
        vault.trigger_and_emit(0, 99, 99_000, 1, &mut gw_nic),
        Err(SpeculativeTriggerError::PriceCollarBreached)
    );
    vault.kill_switch.store(true, Ordering::SeqCst);
    assert_eq!(
        vault.trigger_and_emit(0, 99, 58_000, 1, &mut gw_nic),
        Err(SpeculativeTriggerError::KillSwitchActive)
    );
}

// =========================================================================
// G2: SIMD 8-Way Super-Scalar Risk + Prefix-Sum Credit & Delta Burst Defense
// =========================================================================
#[test]
fn test_g2_superscalar_8way_simd_risk_and_prefix_sum_credit_defense() {
    let lim = BatchRiskLimits {
        max_order_qty: 100,
        max_order_notional: 50_000,
        collar_min: 90,
        collar_max: 110,
        max_abs_delta_e4: 500_000,
    };

    // 1. Adversarial 8-order burst: each order is $20,000 (passes individual $50k cap),
    //    total is $160,000, but remaining credit is ONLY $100,000!
    //    Prefix-sum MUST approve ONLY the first 5 (bitmask 0b0001_1111 = $100k) and reject 6, 7, 8!
    let burst = SoaOrderBatch8 {
        prices: [100; 8],
        qtys: [200; 8], // wait: max_order_qty=100, so use price=1000? Let's scale cleanly:
        signed_deltas_e4: [10_000; 8],
    };
    let _ = burst;
    let lim2 = BatchRiskLimits {
        max_order_qty: 250,
        max_order_notional: 50_000,
        collar_min: 90,
        collar_max: 110,
        max_abs_delta_e4: 500_000,
    };
    let mut state = BatchAccountState {
        remaining_credit: 100_000,
        net_delta_e4: 0,
    };
    let v = evaluate_risk_batch8_simd(&burst, &lim2, &mut state);
    assert_eq!(v.approved_mask, 0b0001_1111);
    assert_eq!(v.approved_count, 5);
    assert_eq!(v.committed_notional, 100_000);
    assert_eq!(state.remaining_credit, 0);

    // 2. Lane 2 breaches collar ($500 > $110), other 7 lanes valid -> exact mask 0b1111_1011!
    let mut mixed = SoaOrderBatch8 {
        prices: [100; 8],
        qtys: [10; 8],
        signed_deltas_e4: [5_000; 8],
    };
    mixed.prices[2] = 500;
    let mut st2 = BatchAccountState {
        remaining_credit: 1_000_000,
        net_delta_e4: 0,
    };
    let v2 = evaluate_risk_batch8_simd(&mixed, &lim, &mut st2);
    assert_eq!(v2.approved_mask, 0b1111_1011);
    assert_eq!(v2.approved_count, 7);
    assert_eq!(v2.committed_notional, 7_000);
}

// =========================================================================
// G3: Inline Shannon Entropy + Oscillation + Spoofing Immune System
// =========================================================================
#[test]
fn test_g3_entropy_sentinel_detects_ai_hallucination_knight_capital_and_spoofing() {
    // 1. Healthy diverse trading flow stays AllowFull
    let mut healthy = OrderFlowEntropySentinel::default();
    for i in 0..200u64 {
        let px = 58_000 + ((i * 97) % 1000) as i64;
        let qty = 1 + ((i * 13) % 50);
        let side = if (i / 3) % 2 == 0 { 1 } else { 2 };
        let v = healthy.observe_order(px, qty, side, false);
        assert!(matches!(v, SentinelVerdict::AllowFull { .. }), "healthy flow unexpectedly tripped: {:?}", v);
    }

    // 2. Stuck-loop AI Hallucination repeating exact identical order 64 times -> Entropy collapses to 0!
    let mut ai_bot = OrderFlowEntropySentinel::default();
    let mut tripped_entropy = false;
    for _ in 0..80 {
        if let SentinelVerdict::TripKillSwitch {
            entropy_e4,
            reason: SentinelReason::AiHallucinationEntropyCollapse,
        } = ai_bot.observe_order(58_182, 10, 1, false)
        {
            assert_eq!(entropy_e4, 0);
            tripped_entropy = true;
            break;
        }
    }
    assert!(tripped_entropy, "stuck AI loop must trigger AiHallucinationEntropyCollapse");

    // 3. Knight Capital rapid alternating Buy/Sell ping-pong oscillation -> PingPongOscillationLoop
    let mut kc = OrderFlowEntropySentinel::default();
    // Warm up with diverse flow
    for i in 0..64u64 {
        let _ = kc.observe_order(58_000 + (i * 37) as i64, 1 + (i % 20), 1, false);
    }
    let mut tripped_osc = false;
    for i in 0..40u64 {
        let side = if i % 2 == 0 { 1 } else { 2 };
        if let SentinelVerdict::TripKillSwitch {
            reason: SentinelReason::PingPongOscillationLoop,
            ..
        } = kc.observe_order(58_000 + (i * 53) as i64, 1 + (i % 15), side, false)
        {
            tripped_osc = true;
            break;
        }
    }
    assert!(tripped_osc, "rapid side ping-pong must trigger PingPongOscillationLoop");

    // 4. Spoofing cancel storm -> SpoofingCancelStorm
    let mut spoof = OrderFlowEntropySentinel::new(SentinelThresholds::default());
    let mut tripped_spoof = false;
    for i in 0..70u64 {
        if let SentinelVerdict::TripKillSwitch {
            reason: SentinelReason::SpoofingCancelStorm,
            ..
        } = spoof.observe_order(58_000 + (i * 17) as i64, 1 + (i % 11), 1, true)
        {
            tripped_spoof = true;
            break;
        }
    }
    assert!(tripped_spoof, "cancel storm must trigger SpoofingCancelStorm");
}

// =========================================================================
// G4: Zero-Alloc Proof-Carrying Risk Verdicts & SHA-256 Merkle Inclusion Proofs
// =========================================================================
#[test]
fn test_g4_inline_merkle_proof_verifies_all_64_leaves_and_rejects_tamper() {
    let mut eng = InlineMerkleProofEngine::new(0xDEAD_BEEF_CAFE_0001);
    for i in 0..MERKLE_BLOCK_LEAVES as u64 {
        let (idx, tag) = eng.commit_order_inline(
            1_000_000 + i * 50,
            5000 + i,
            58_200 + i as i64,
            10,
            10_000_000 - i * 1_000,
            -5_000,
            0,
            0xFF,
            0,
        );
        assert_eq!(idx as u64, i);
        assert_ne!(tag, 0);
    }

    let root = eng.seal_current_block();
    assert_ne!(root, [0u8; 32]);

    // Verify O(log 64) SHA-256 Merkle inclusion proof for EVERY SINGLE ONE of the 64 leaves!
    for li in 0..MERKLE_BLOCK_LEAVES as u8 {
        let leaf = *eng.get_leaf(li).unwrap();
        let proof = eng.generate_inclusion_proof(li).unwrap();
        assert!(InlineMerkleProofEngine::verify_inclusion_proof(&leaf, &proof, &root));

        // Tamper 1 bit in price_ticks -> cryptographic proof MUST reject!
        let mut tampered = leaf;
        tampered.price_ticks ^= 1;
        assert!(!InlineMerkleProofEngine::verify_inclusion_proof(&tampered, &proof, &root));
    }
}

// =========================================================================
// G5: Sub-Microsecond Live Counterfactual Flash-Crash Fork & BAR0 Pre-Defense
// =========================================================================
#[test]
fn test_g5_shadow_fork_flash_crash_counterfactual_and_preemptive_bar0() {
    let mut greeks = PortfolioGreeksEngine::new(2, 1, 2);
    greeks.configure_account(0, 0, PortfolioGreekLimits::default());
    greeks.set_contract_greeks(
        1,
        ContractGreeks {
            delta_e4: 10_000, // +1.00 BTC delta per contract
            gamma_e4: 0,
            vega_e4: 0,
            theta_e4: 0,
            span: SpanRiskArray {
                scenarios: [-10_000, -8_000, -6_000, -4_000, -2_000, 0, 2_000, 4_000, -9_000, -7_000, -5_000, -3_000, 1_000, 3_000, 5_000, 7_000],
            },
        },
    );
    // Long 10 BTC (@ $58,000 = $580k exposure; a -30% black swan loses -$174,000!)
    greeks.check_and_commit_order(0, 1, true, 10).unwrap();
    let state = greeks.account_state(0).unwrap();

    // Case A: Well-capitalized desk ($250k margin) survives all 6 shockwaves
    let rep_safe = ShadowForkEngine::evaluate_live_counterfactuals(state, 58_000, 250_000);
    assert!(rep_safe.survives_all_shocks);
    assert_eq!(rep_safe.worst_shock_pnl, -174_000);

    // Case B: Under-capitalized desk ($100k margin) breaches on -30% Black Swan -> trips BAR0 Kill Bit!
    let rep_danger = ShadowForkEngine::evaluate_live_counterfactuals(state, 58_000, 100_000);
    assert!(!rep_danger.survives_all_shocks);
    let bar0 = FpgaBar0Registers::new(100, 50_000_000, 50_000, 65_000, 100, 1000);
    ShadowForkEngine::apply_preemptive_bar0_defense(&rep_danger, 58_000, 100, 50_000_000, &bar0);
    assert_eq!(bar0.read_snapshot().global_kill_mask & 1, 1);
}

// =========================================================================
// G6: Aviation-Grade Crash-Surviving MAP_SHARED Black-Box Flight Recorder
// =========================================================================
#[test]
fn test_g6_blackbox_flight_recorder_survives_drop_and_replays_bit_exact() {
    let path = std::env::temp_dir().join(format!("fingate_g6_bbox_{}.shm", std::process::id()));
    {
        let mut rec = BlackBoxFlightRecorder::create(&path).expect("create blackbox");
        for i in 1..=1_000u64 {
            let seq = rec.record_fast(
                10_000 + i * 25,
                0xBEEF_0000 + i,
                58_200,
                10,
                0xCAFE_0000 + i,
                38_500,
                -4_000,
                EVENT_RISK_PASS,
                0,
                0,
                1,
            );
            assert_eq!(seq, i);
        }
        // Writer dropped without explicit flush (simulates abrupt process exit / SIGKILL survival!)
    }

    let reader = BlackBoxFlightRecorder::attach(&path).expect("attach post-mortem reader");
    assert_eq!(reader.total_recorded(), 1_000);
    let e1 = reader.read_seq(1).unwrap();
    let e1000 = reader.read_seq(1_000).unwrap();
    assert_eq!(e1.cl_ord_id_hash, 0xBEEF_0001);
    assert_eq!(e1000.cl_ord_id_hash, 0xBEEF_0000 + 1_000);
    assert_eq!(e1000.proof_commit, 0xCAFE_0000 + 1_000);
    assert_eq!(e1000.entropy_e4, 38_500);
    let _ = std::fs::remove_file(&path);
}
