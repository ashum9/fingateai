//! Comprehensive Month 4 Integration Test Suite (`tests/shield_month4_test.rs`).

use traffic_gateway::shield::cod_engine::CancelOnDisconnectEngine;
use traffic_gateway::shield::multiplexer::StrategyPodMultiplexer;
use traffic_gateway::shield::standby::{GatewayNodeRole, StandbyGatewayNode, StateReplicationPacket};

#[test]
fn test_month4_strategy_pod_multiplexing_and_routing() {
    let mut mux = StrategyPodMultiplexer::new("GATEWAY");
    mux.register_pod("pod-1");
    mux.register_pod("pod-2");

    assert!(mux.is_pod_active("pod-1"));
    assert!(mux.is_pod_active("pod-2"));

    // Register orders from different pods
    let wire_1 = mux.router.register_outbound_order("pod-1", "P1-ORD-1", "BTC-USDT", 10, 95000, true, 1000);
    let wire_2 = mux.router.register_outbound_order("pod-2", "P2-ORD-1", "ETH-USDT", 50, 3200, false, 1000);

    assert!(wire_1.contains("pod-1"));
    assert!(wire_2.contains("pod-2"));
    assert_ne!(wire_1, wire_2);

    // Partial fill on wire_1 (4 filled, 6 remaining)
    let (pod, orig_id, rem) = mux.router.route_inbound_fill(&wire_1, 4).unwrap();
    assert_eq!(pod, "pod-1");
    assert_eq!(orig_id, "P1-ORD-1");
    assert_eq!(rem, 6);

    // Complete fill on wire_2 (50 filled, 0 remaining)
    let (pod2, orig_id2, rem2) = mux.router.route_inbound_fill(&wire_2, 50).unwrap();
    assert_eq!(pod2, "pod-2");
    assert_eq!(orig_id2, "P2-ORD-1");
    assert_eq!(rem2, 0);
}

#[test]
fn test_month4_pod_crash_grace_reconnect_recovery() {
    let mut cod = CancelOnDisconnectEngine::new(3000); // 3 second grace window
    let mut mux = StrategyPodMultiplexer::new("GW");
    mux.register_pod("strat-pod");

    let wire_id = mux.router.register_outbound_order("strat-pod", "ORD-LOCAL", "SOL-USD", 100, 150, true, 1000);

    // Pod crashes at t=2000
    cod.on_pod_crash("strat-pod", 2000);
    assert!(cod.is_pod_in_grace("strat-pod"));

    // Fill arrives while pod is offline at t=2500
    mux.router.route_inbound_fill(&wire_id, 30);
    cod.on_execution_report("strat-pod", &wire_id, "ORD-LOCAL", 30, 150, 70, 2500);

    // Pod reconnects at t=2800 (within 2000+3000=5000ms deadline)
    let buffered_fills = cod.on_pod_reconnect("strat-pod", 2800).expect("Should successfully recover fills");
    assert_eq!(buffered_fills.len(), 1);
    assert_eq!(buffered_fills[0].wire_cl_ord_id, wire_id);
    assert_eq!(buffered_fills[0].fill_qty, 30);
    assert_eq!(buffered_fills[0].leaves_qty, 70);
    assert!(!cod.is_pod_in_grace("strat-pod"));

    // Check expiration at t=5100 -> NO cancels emitted because pod reconnected!
    let cancels = cod.check_grace_expirations(5100, &mut mux);
    assert!(cancels.is_empty());
}

#[test]
fn test_month4_pod_crash_grace_expiration_and_invariant_i7() {
    let mut cod = CancelOnDisconnectEngine::new(4000); // 4 second grace
    let mut mux = StrategyPodMultiplexer::new("GW");
    mux.register_pod("crashed-pod");
    mux.register_pod("sibling-pod");

    let w_crashed_open = mux.router.register_outbound_order("crashed-pod", "ORD-OPEN", "BTC-USD", 5, 95000, true, 1000);
    let w_crashed_filled = mux.router.register_outbound_order("crashed-pod", "ORD-FILLED", "BTC-USD", 10, 95000, true, 1000);
    let w_sibling_open = mux.router.register_outbound_order("sibling-pod", "ORD-SIB", "BTC-USD", 25, 95000, true, 1000);

    // Completely fill ORD-FILLED
    mux.router.route_inbound_fill(&w_crashed_filled, 10);

    // Pod crashes at t=2000
    cod.on_pod_crash("crashed-pod", 2000);

    // Clock reaches t=6001 (>2000 + 4000 deadline)
    let cancels = cod.check_grace_expirations(6001, &mut mux);

    // Invariant I7: Cancel emitted ONLY for w_crashed_open!
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].orig_wire_cl_ord_id, w_crashed_open);
    assert_eq!(cancels[0].pod_id, "crashed-pod");

    // Verify filled order was NOT cancelled
    assert_eq!(mux.router.get_order(&w_crashed_filled).unwrap().leaves_qty, 0);
    // Verify healthy sibling order was NOT touched
    assert_eq!(mux.router.get_order(&w_sibling_open).unwrap().leaves_qty, 25);
}

#[test]
fn test_month4_hot_standby_replication_and_failover() {
    let mut standby = StandbyGatewayNode::new(250); // 250ms watchdog timeout

    let rep1 = StateReplicationPacket {
        primary_seq_id: 1,
        next_sender_seq: 10,
        next_target_seq: 5,
        active_orders: vec![("ORD-1".to_string(), 100)],
        timestamp_ms: 1000,
    };
    standby.apply_replication(rep1);
    assert_eq!(standby.next_sender_seq, 10);
    assert_eq!(standby.working_orders.get("ORD-1"), Some(&100));

    // Stale replication packet (id 1 <= 1) is ignored
    let rep_stale = StateReplicationPacket {
        primary_seq_id: 1,
        next_sender_seq: 99,
        next_target_seq: 99,
        active_orders: vec![],
        timestamp_ms: 999,
    };
    standby.apply_replication(rep_stale);
    assert_eq!(standby.next_sender_seq, 10);

    // Newer replication packet (id 2) updates state
    let rep2 = StateReplicationPacket {
        primary_seq_id: 2,
        next_sender_seq: 15,
        next_target_seq: 8,
        active_orders: vec![("ORD-1".to_string(), 50), ("ORD-2".to_string(), 20)],
        timestamp_ms: 1100,
    };
    standby.apply_replication(rep2);
    assert_eq!(standby.next_sender_seq, 15);
    assert_eq!(standby.working_orders.len(), 2);

    // Heartbeat check @1200ms (100ms since last primary pulse) -> still Standby
    assert!(!standby.check_watchdog(1200));
    assert_eq!(standby.role, GatewayNodeRole::Standby);

    // Heartbeat check @1400ms (300ms since last primary pulse > 250ms timeout) -> Failover!
    assert!(standby.check_watchdog(1400));
    assert_eq!(standby.role, GatewayNodeRole::FailedOverActive);
    assert_eq!(standby.next_sender_seq, 15); // Exact continuity
}

#[tokio::test]
async fn test_month4_live_tcp_ingress_pipeline() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::Mutex;
    use traffic_gateway::fix::wire::{FixFrameBuilder, FixTcpDefragmenter, FixWireView};
    use traffic_gateway::risk::engine::{AccountRiskConfig, InstrumentRiskConfig, PreTradeRiskEngine};
    use traffic_gateway::shield::ingress::SessionShieldTcpServer;
    use traffic_gateway::shield::multiplexer::StrategyPodMultiplexer;

    let mux = Arc::new(Mutex::new(StrategyPodMultiplexer::new("GW-TCP")));
    let mut risk_raw = PreTradeRiskEngine::new();
    risk_raw.register_account(AccountRiskConfig {
        account_id: "SHIELD_MAIN_ACC".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 10_000_000_000,
        gcra_tau_ns: 100,
        gcra_burst_limit_ns: 1_000_000_000,
    });
    risk_raw.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 1_000,
            max_order_notional: 100_000_000,
            price_collar_bps: 1000,
            reference_price: 95_000,
        },
    );
    let risk = Arc::new(Mutex::new(risk_raw));

    let server = SessionShieldTcpServer::bind("127.0.0.1:0", mux.clone(), risk, None)
        .await
        .expect("Should bind server");
    let addr = server.local_addr;

    let server_task = tokio::spawn(async move {
        let _ = server.run().await;
    });

    let mut client = TcpStream::connect(addr).await.expect("Should connect to server");
    client.set_nodelay(true).unwrap();

    let mut defrag = FixTcpDefragmenter::new();
    let mut buf = [0u8; 4096];

    // 1. Send Logon (35=A)
    let mut logon = FixFrameBuilder::new();
    logon.push_str(35, "A");
    logon.push_u64(34, 1);
    logon.push_str(49, "STRAT-POD-1");
    logon.push_str(56, "FINGATE");
    logon.push_u64(108, 30);
    client.write_all(&logon.finish_soh_bytes(false, false)).await.unwrap();

    let n = client.read(&mut buf).await.unwrap();
    let frames = defrag.feed(&buf[..n]);
    assert_eq!(frames.len(), 1);
    let v_logon = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(v_logon.msg_type(), Some("A"));
    assert_eq!(v_logon.get_str(49), Some("FINGATE"));
    assert_eq!(v_logon.get_str(56), Some("STRAT-POD-1"));

    // 2. Send NewOrderSingle (35=D) - Valid order
    let mut ord = FixFrameBuilder::new();
    ord.push_str(35, "D");
    ord.push_u64(34, 2);
    ord.push_str(49, "STRAT-POD-1");
    ord.push_str(56, "FINGATE");
    ord.push_str(11, "ORD-ALPHA-1");
    ord.push_str(55, "BTC-USDT");
    ord.push_str(54, "1");
    ord.push_u64(38, 5);
    ord.push_u64(44, 95050);
    ord.push_str(50, "strat-pod-1");
    client.write_all(&ord.finish_soh_bytes(false, false)).await.unwrap();

    let n = client.read(&mut buf).await.unwrap();
    let frames = defrag.feed(&buf[..n]);
    assert_eq!(frames.len(), 1);
    let v_fill = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(v_fill.msg_type(), Some("8"));
    assert_eq!(v_fill.get_str(11), Some("ORD-ALPHA-1"));
    assert_eq!(v_fill.get_str(150), Some("2")); // Fill
    assert_eq!(v_fill.get_str(39), Some("2"));  // Filled
    assert_eq!(v_fill.get_u64(32), Some(5));    // LastQty
    assert_eq!(v_fill.get_u64(151), Some(0));   // LeavesQty

    // 3. Send NewOrderSingle (35=D) - Violating Max Quantity (>1000)
    let mut ord_rej = FixFrameBuilder::new();
    ord_rej.push_str(35, "D");
    ord_rej.push_u64(34, 3);
    ord_rej.push_str(49, "STRAT-POD-1");
    ord_rej.push_str(56, "FINGATE");
    ord_rej.push_str(11, "ORD-FAT-FINGER");
    ord_rej.push_str(55, "BTC-USDT");
    ord_rej.push_str(54, "1");
    ord_rej.push_u64(38, 99999); // Exceeds 1000
    ord_rej.push_u64(44, 95050);
    ord_rej.push_str(50, "strat-pod-1");
    client.write_all(&ord_rej.finish_soh_bytes(false, false)).await.unwrap();

    let n = client.read(&mut buf).await.unwrap();
    let frames = defrag.feed(&buf[..n]);
    assert_eq!(frames.len(), 1);
    let v_rej = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(v_rej.msg_type(), Some("8"));
    assert_eq!(v_rej.get_str(11), Some("ORD-FAT-FINGER"));
    assert_eq!(v_rej.get_str(150), Some("8")); // Rejected
    assert_eq!(v_rej.get_str(39), Some("8"));  // Rejected

    // Clean up
    drop(client);
    server_task.abort();
}
