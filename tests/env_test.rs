use std::time::Duration;
use traffic_gateway::env::{Env, RealEnv, SimEnv};

#[test]
fn test_real_env_basic() {
    let env = RealEnv::new();
    assert!(env.platform_tag().contains("REF-"));
    let t1 = env.now_nanos();
    std::thread::sleep(Duration::from_millis(10));
    let t2 = env.now_nanos();
    assert!(t2 > t1);
}

#[test]
fn test_sim_env_deterministic_time_and_prng() {
    let env = SimEnv::new(42);
    assert_eq!(env.now_nanos(), 0);
    assert_eq!(env.platform_tag(), "SIM-ENV (Deterministic Simulation)");

    env.advance_nanos(1000);
    assert_eq!(env.now_nanos(), 1000);

    let val1 = env.next_u64();
    let val2 = env.next_u64();
    assert_ne!(val1, val2);

    // Verify seed reproducibility
    let env2 = SimEnv::new(42);
    assert_eq!(env2.next_u64(), val1);
    assert_eq!(env2.next_u64(), val2);
}
