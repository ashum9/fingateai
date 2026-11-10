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

#[test]
fn test_month5_logout_frame_and_socket_rst() {
    use std::net::{TcpListener, TcpStream};
    use traffic_gateway::killswitch::layers::{
        build_logout_frame, build_mass_cancel_frame, configure_socket_hard_rst,
        DefaultHardwareWatchdogHook, DefaultKernelDropHook, HardwareWatchdogTripHook,
        KernelPacketDropHook,
    };

    // 0. Verify Mass Cancel frame generation (35=q)
    let mass_frame = build_mass_cancel_frame("MASS-KILL-TEST");
    let mass_text = String::from_utf8(mass_frame.clone()).unwrap();
    assert!(mass_text.starts_with("8=FIX.4.4\x019="));
    assert!(mass_text.contains("\x0135=q\x0111=MASS-KILL-TEST\x01530=7\x01"));
    assert!(mass_text.ends_with("\x01"));

    // 1. Verify Logout frame generation and checksum
    let frame = build_logout_frame("EMERGENCY_KILL_SWITCH");
    let text = String::from_utf8(frame.clone()).unwrap();
    assert!(text.starts_with("8=FIX.4.4\x019="));
    assert!(text.contains("\x0135=5\x0158=EMERGENCY_KILL_SWITCH\x01"));
    assert!(text.ends_with("\x01"));

    // Verify CheckSum computation
    let idx_10 = text.rfind("10=").unwrap();
    let body_and_header = &frame[..idx_10];
    let expected_cs = body_and_header.iter().map(|&b| b as u32).sum::<u32>() % 256;
    let actual_cs: u32 = text[idx_10 + 3..text.len() - 1].parse().unwrap();
    assert_eq!(actual_cs, expected_cs);

    // 2. Verify Socket SO_LINGER=0 RST configuration
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
    let _server = listener.accept().unwrap().0;

    assert!(configure_socket_hard_rst(&client).is_ok());

    // 3. Verify eBPF & Watchdog hook default interfaces
    let drop_hook = DefaultKernelDropHook;
    assert!(drop_hook.drop_all_inbound_packets("eth0").is_ok());

    let watchdog_hook = DefaultHardwareWatchdogHook;
    assert!(watchdog_hook.trip_hardware_watchdog("Manual Operator Kill Switch").is_ok());
}
