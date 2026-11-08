//! Month 5 Comprehensive Integration Test Suite (`tests/killswitch_month5_test.rs`).

use traffic_gateway::killswitch::layers::{KillSwitchEngine, KillSwitchLayer};
use traffic_gateway::killswitch::telemetry::GatewayTelemetry;

#[test]
fn test_month5_kill_switch_six_layers_and_mass_cancels() {
    let engine = KillSwitchEngine::new();
    assert!(!engine.is_active());

    let orders = vec![
        "FG-ORD-001".to_string(),
        "FG-ORD-002".to_string(),
        "FG-ORD-003".to_string(),
    ];

    let result = engine.execute_emergency_shutdown(&orders, 1_731_000_000_000);
    assert!(engine.is_active());
    assert_eq!(result.mass_cancels_generated, 3);
    assert_eq!(result.layers_executed.len(), 6);

    // Verify all 6 layers executed in order
    assert_eq!(result.layers_executed[0].0, KillSwitchLayer::Layer1InlineGate);
    assert_eq!(result.layers_executed[1].0, KillSwitchLayer::Layer2MassCancel);
    assert_eq!(result.layers_executed[2].0, KillSwitchLayer::Layer3SessionLogout);
    assert_eq!(result.layers_executed[3].0, KillSwitchLayer::Layer4SocketHardRst);
    assert_eq!(result.layers_executed[4].0, KillSwitchLayer::Layer5KernelEbpfDrop);
    assert_eq!(result.layers_executed[5].0, KillSwitchLayer::Layer6WatchdogTrip);

    // Total execution time under 50 microseconds
    assert!(result.total_activation_duration_ns < 50_000);

    // Reset
    engine.reset_kill_switch();
    assert!(!engine.is_active());
}

#[test]
fn test_month5_telemetry_atomic_counters_and_prometheus_render() {
    let telem = GatewayTelemetry::new();

    telem.record_order_ingress();
    telem.record_order_ingress();
    telem.record_order_egress();
    telem.record_order_rejected();
    telem.record_fill(false); // Partial fill: leaves > 0, working orders unchanged
    telem.record_fill(true);  // Complete fill: working orders decremented
    telem.record_cancel();

    telem.set_kill_switch(true);

    let output = telem.render_prometheus();
    assert!(output.contains("fingate_orders_ingress_total 2"));
    assert!(output.contains("fingate_orders_egress_total 1"));
    assert!(output.contains("fingate_orders_rejected_total 1"));
    assert!(output.contains("fingate_fills_routed_total 2"));
    assert!(output.contains("fingate_cancels_routed_total 1"));
    assert!(output.contains("fingate_kill_switch_active 1"));
    assert!(output.contains("# TYPE fingate_uptime_seconds counter"));
}
