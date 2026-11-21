//! Phase D6: `fingate-vopr` Deterministic Multi-Fault Cluster Simulation Verification Suite.

use traffic_gateway::vopr::VoprSimulator;

#[test]
fn test_vopr_bit_exact_determinism_reproducibility() {
    let r1 = VoprSimulator::run_seed(0xF146_A7E0_0000_0042, 400).expect("seed must pass");
    let r2 = VoprSimulator::run_seed(0xF146_A7E0_0000_0042, 400).expect("seed must pass");
    assert_eq!(r1, r2, "VOPR simulation must be 100% bit-exact deterministic for identical seed");
    assert!(r1.orders_approved > 0);
    assert!(r1.view_changes > 0);
    assert!(r1.split_brain_blocked > 0);
}

#[test]
fn test_vopr_1000_seeded_multi_fault_cluster_runs_zero_violations() {
    let summary = VoprSimulator::run_seed_suite(1, 1_000, 120)
        .expect("all 1,000 VOPR multi-fault seeds must maintain Invariants I1-I10");
    assert_eq!(summary.seeds_tested, 1_000);
    assert_eq!(summary.total_ticks, 120_000);
    assert!(summary.total_orders_approved > 10_000);
    assert!(summary.total_replaces_raced > 1_000);
    assert!(summary.total_view_changes > 5_000);
    assert!(summary.total_split_brain_blocked > 5_000);
    assert!(summary.total_bitrot_repaired > 1_000);
}
