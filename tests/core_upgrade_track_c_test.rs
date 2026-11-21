//! Track C (Phases C1–C10): Comprehensive Verification Suite for FinGate Core Engine Upgrade
//! & Hardware-Silicon Co-Design Research.

use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use traffic_gateway::attestation::{hex_encode, sha256, AttestationEnclave};
use traffic_gateway::dpu::dma_ring::{
    create_host_dpu_channel, DpuTelemetrySlot, DPU_VERDICT_APPROVED, DPU_VERDICT_FILLED,
};
use traffic_gateway::dpu::DpuCompanionAgent;
use traffic_gateway::env::HardwareTscClock;
use traffic_gateway::fix::wire::{
    simd_checksum_mod256, simd_sum_mod256, FixFrameBuilder, FixTcpDefragmenter, FixWireView,
    SbeWireView, SOH,
};
use traffic_gateway::hw_sync::bar0::{
    FpgaBar0Registers, FpgaEdgeGatekeeperModel, FpgaGateVerdict, BAR0_MAGIC_VER,
};
use traffic_gateway::killswitch::layers::{
    build_logout_frame_into, build_mass_cancel_frame_into, build_single_cancel_frame_into,
    KillSwitchEngine, LinuxWatchdogHook,
};
use traffic_gateway::ring::SpscRing;
use traffic_gateway::risk::audit::ComplianceEvidencePack;
use traffic_gateway::risk::engine::{
    AccountRiskConfig, InstrumentRiskConfig, PreTradeRiskEngine, RiskRejectionReason,
};
use traffic_gateway::shield::ingress::LockFreeSessionShieldServer;
use traffic_gateway::shield::multiplexer::FastClOrdIdRouter;
use traffic_gateway::sys::{lock_process_memory, pin_current_thread_to_core, HugePageArena};
use traffic_gateway::transport::af_xdp::{
    evaluate_xdp_packet_filter, AfXdpUmem, AfXdpUmemConfig, LinuxEbpfDropHook, XdpAction, XdpDesc,
};
use traffic_gateway::transport::dpdk::{DpdkPortConfig, DpdkTransport};
use traffic_gateway::transport::efvi::{CtpioInOrderGuard, EfViConfig, EfViTransport, EfViTxMode};
use traffic_gateway::transport::{SimNicTransport, WireTransport};
use traffic_gateway::wal::{AsyncGroupCommitWal, SyncMode, WriteAheadLog, WAL_FLAG_ATTESTATION_ANCHOR};

// =========================================================================
// Phase C1: Lock-Free SPSC Sharded Core Worker + TCP Ingress (Zero Mutexes)
// =========================================================================
#[tokio::test]
async fn test_c1_lock_free_session_shield_server_end_to_end() {
    let mut risk = PreTradeRiskEngine::new();
    risk.register_account(AccountRiskConfig {
        account_id: "SHIELD_MAIN_ACC".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 50_000_000_000,
        gcra_tau_ns: 100,
        gcra_burst_limit_ns: 1_000_000_000,
    });
    risk.register_instrument(
        1,
        InstrumentRiskConfig {
            max_order_qty: 500,
            max_order_notional: 100_000_000,
            price_collar_bps: 1000,
            reference_price: 95_000,
        },
    );

    let server = LockFreeSessionShieldServer::bind("127.0.0.1:0", "FG-LF", risk, None, None)
        .await
        .expect("bind lock-free server");
    let addr = server.local_addr;
    let handle = tokio::spawn(async move {
        let _ = server.run().await;
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    let mut defrag = FixTcpDefragmenter::new();
    let mut buf = [0u8; 4096];

    // Send valid order -> Approved & Filled via zero-mutex SPSC core worker
    let mut ord = FixFrameBuilder::new();
    ord.push_str(35, "D")
        .push_u64(34, 1)
        .push_str(49, "BOT-1")
        .push_str(56, "FINGATE")
        .push_str(11, "LF-ORD-1")
        .push_str(55, "BTC-USDT")
        .push_str(54, "1")
        .push_u64(38, 10)
        .push_u64(44, 95_000);
    client.write_all(&ord.finish_soh_bytes(false, false)).await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let frames = defrag.feed(&buf[..n]);
    assert_eq!(frames.len(), 1);
    let view = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(view.msg_type(), Some("8"));
    assert_eq!(view.get_str(150), Some("2")); // Filled
    assert!(view.get_str(37).unwrap().starts_with("FG-LF-P001-"));

    // Send fat-finger order (qty 9999 > 500) -> Rejected
    let mut bad = FixFrameBuilder::new();
    bad.push_str(35, "D")
        .push_u64(34, 2)
        .push_str(49, "BOT-1")
        .push_str(56, "FINGATE")
        .push_str(11, "LF-ORD-BAD")
        .push_str(55, "BTC-USDT")
        .push_str(54, "1")
        .push_u64(38, 9999)
        .push_u64(44, 95_000);
    client.write_all(&bad.finish_soh_bytes(false, false)).await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let frames = defrag.feed(&buf[..n]);
    let view_rej = FixWireView::parse_and_validate(&frames[0]).unwrap();
    assert_eq!(view_rej.get_str(150), Some("8")); // Rejected

    drop(client);
    handle.abort();
}

// =========================================================================
// Phase C2: SIMD Checksum Equivalence + Zero-Copy SBE Binary Wire Parser
// =========================================================================
#[test]
fn test_c2_simd_checksum_equivalence_and_sbe_parser() {
    // Exhaustive length sweep (0..257 bytes) verifying SIMD checksum matches scalar reference identically
    for len in 0..=257usize {
        let mut data = Vec::with_capacity(len);
        for i in 0..len {
            let b = if i % 11 == 0 { b'|' } else { ((i * 37 + 13) & 0x7F) as u8 };
            data.push(b);
        }
        let scalar_soh: u8 = data.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        assert_eq!(simd_sum_mod256(&data), scalar_soh);

        let scalar_pipe: u8 = data
            .iter()
            .fold(0u8, |a, &b| a.wrapping_add(if b == b'|' { SOH } else { b }));
        assert_eq!(simd_checksum_mod256(&data, b'|'), scalar_pipe);
    }

    // Zero-copy SBE Little-Endian frame decode (CME iLink 3 / Binance SBE style)
    let mut sbe_pkt = Vec::new();
    sbe_pkt.extend_from_slice(&16u16.to_le_bytes()); // block_length = 16
    sbe_pkt.extend_from_slice(&514u16.to_le_bytes()); // template_id = NewOrderSingle
    sbe_pkt.extend_from_slice(&8u16.to_le_bytes()); // schema_id
    sbe_pkt.extend_from_slice(&9u16.to_le_bytes()); // version
    sbe_pkt.extend_from_slice(&95_500u64.to_le_bytes()); // price @ offset 0
    sbe_pkt.extend_from_slice(&25u64.to_le_bytes()); // qty @ offset 8

    let sbe = SbeWireView::parse(&sbe_pkt).expect("valid SBE frame");
    assert_eq!(sbe.block_length, 16);
    assert_eq!(sbe.template_id, 514);
    assert_eq!(sbe.read_u64_le(0), Some(95_500));
    assert_eq!(sbe.read_u64_le(8), Some(25));
    assert!(SbeWireView::parse(&sbe_pkt[..6]).is_none());
}

// =========================================================================
// Phase C3: Dense Slot Risk Engine + O(1) STP + Zero-Alloc FastClOrdIdRouter
// =========================================================================
#[test]
fn test_c3_dense_slot_risk_and_fast_fixed_wire_router() {
    let mut risk = PreTradeRiskEngine::new();
    let slot = risk.register_account(AccountRiskConfig {
        account_id: "FAST_SLOT_ACC".to_string(),
        trading_group_id: 7,
        gross_credit_limit: 50_000_000,
        gcra_tau_ns: 1_000,
        gcra_burst_limit_ns: 100_000,
    });
    risk.register_instrument(
        42,
        InstrumentRiskConfig {
            max_order_qty: 100,
            max_order_notional: 10_000_000,
            price_collar_bps: 500,
            reference_price: 10_000,
        },
    );

    assert!(risk.check_order_slot(slot, 111, 42, true, 10_000, 10, 1_000_000).is_ok());
    assert_eq!(
        risk.check_order_slot(slot, 111, 42, true, 10_000, 10, 1_002_000),
        Err(RiskRejectionReason::DuplicateClOrdId)
    );
    assert_eq!(
        risk.check_order_slot(slot, 112, 42, false, 9_950, 5, 1_004_000),
        Err(RiskRejectionReason::SelfTradeDetected { resting_cl_ord_id: 111 })
    );

    // Zero-alloc fixed stack wire router
    let mut router = FastClOrdIdRouter::new("FG-NY4");
    let w1 = router.register_outbound_fast(12, 9991, 50, 10_000, true, 1_000);
    assert_eq!(w1.as_str(), "FG-NY4-P012-00000001");
    let (pod, hash, rem) = router.route_inbound_fill_fast(w1.wire_seq, 20).unwrap();
    assert_eq!((pod, hash, rem), (12, 9991, 30));
}

// =========================================================================
// Phase C4: Calibrated Hardware TSC Clock, HugePageArena & AsyncGroupCommitWal
// =========================================================================
#[test]
fn test_c4_tsc_clock_hugepage_and_async_group_commit_wal() {
    let clock = HardwareTscClock::global();
    assert!(clock.freq_hz() > 0);
    let t1 = clock.now_nanos();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let t2 = clock.now_nanos();
    let delta_ms = (t2 - t1) as f64 / 1_000_000.0;
    assert!(delta_ms >= 3.0 && delta_ms < 50.0, "TSC delta was {} ms", delta_ms);

    let _ = pin_current_thread_to_core(0).unwrap();
    let _ = lock_process_memory();
    let arena = HugePageArena::new(8192).unwrap();
    assert_eq!((arena.as_slice().as_ptr() as usize) % 64, 0);

    // Off-thread Group-Commit WAL durability + crash-recovery readback
    let dir = Path::new("target/test_c4_async_wal");
    let _ = fs::remove_dir_all(dir);
    let path = dir.join("async_group.wal");

    {
        let mut async_wal = AsyncGroupCommitWal::open(&path, true).unwrap();
        for seq in 1..=250u64 {
            async_wal.enqueue(seq, seq * 1_000, 0, b"8=FIX.4.4|35=D|55=BTCUSDT|");
        }
        let committed = async_wal.shutdown_and_sync().unwrap();
        assert_eq!(committed, 250);
    }

    // Reopen synchronously and verify every single CRC32C & hash-chain record survived!
    let mut recovered = WriteAheadLog::open(&path, SyncMode::None).unwrap();
    assert_eq!(recovered.record_count(), 250);
    assert_eq!(recovered.corrupted_records_truncated(), 0);
    let rec = recovered.read_by_seq(250).unwrap().unwrap();
    assert_eq!(rec.payload, b"8=FIX.4.4|35=D|55=BTCUSDT|");
    let _ = fs::remove_dir_all(dir);
}

// =========================================================================
// Phase C5: Zero-Alloc Kill Switch Byte-Exact FIX Verification & Watchdog Hook
// =========================================================================
#[test]
fn test_c5_zero_alloc_kill_switch_all_frames_valid_fix44() {
    let mut buf = [0u8; 160];

    // 1. Validate Mass Cancel (35=q)
    let mlen = build_mass_cancel_frame_into("MASS-KILL-ALL", &mut buf);
    let mv = FixWireView::parse_and_validate(&buf[..mlen]).expect("valid 35=q");
    assert_eq!(mv.msg_type(), Some("q"));

    // 2. Validate Logout (35=5)
    let llen = build_logout_frame_into("EMERGENCY_KILL_SWITCH_ACTIVATED", &mut buf);
    let lv = FixWireView::parse_and_validate(&buf[..llen]).expect("valid 35=5");
    assert_eq!(lv.msg_type(), Some("5"));

    // 3. Validate 1,000 individual 35=F batch cancel frames pass strict BodyLength & CheckSum verification!
    let mut orders = Vec::with_capacity(1_000);
    for i in 0..1_000usize {
        let wire_id = format!("FG-NY4-pod-alpha-{:08}", i + 1);
        let flen = build_single_cancel_frame_into(i, &wire_id, &mut buf);
        let v = FixWireView::parse_and_validate(&buf[..flen])
            .expect("every single 35=F frame must have exact BodyLength & CheckSum");
        assert_eq!(v.msg_type(), Some("F"));
        assert_eq!(v.get_str(41), Some(wire_id.as_str()));
        orders.push(wire_id);
    }

    // 4. Execute zero-alloc 6-layer shutdown with custom hooks
    let ebpf_hook = LinuxEbpfDropHook::default_pinned();
    let wd_hook = LinuxWatchdogHook::new("/tmp/nonexistent_fingate_wd_test");
    let engine = KillSwitchEngine::with_hooks(Box::new(ebpf_hook), Box::new(wd_hook));
    let res = engine.execute_emergency_shutdown_zero_alloc(&orders, 999_000);
    assert!(res.final_state_active);
    assert_eq!(res.mass_cancels_generated, 1_000);
    assert_eq!(res.layers_executed.len(), 6);
}

// =========================================================================
// Phases C6 & C7: AF_XDP UMEM, XDP Verifier Packet Filter & NIC Transports
// =========================================================================
#[test]
fn test_c6_c7_af_xdp_filter_umem_and_nic_transports() {
    // Build synthetic Ethernet (14B) + IPv4 (20B, proto=TCP) + TCP header (dst_port=7001)
    let mut eth_pkt = vec![0u8; 54];
    eth_pkt[12] = 0x08;
    eth_pkt[13] = 0x00; // IPv4
    eth_pkt[14] = 0x45; // IPv4, IHL=5 (20 bytes)
    eth_pkt[14 + 9] = 6; // TCP
    let port_be = 7001u16.to_be_bytes();
    eth_pkt[34 + 2] = port_be[0];
    eth_pkt[34 + 3] = port_be[1];

    // Normal mode -> XDP_REDIRECT into AF_XDP UMEM
    assert_eq!(evaluate_xdp_packet_filter(&eth_pkt, 0, 7001), XdpAction::Redirect);
    // Kill switch Layer 5 engaged -> XDP_DROP before sk_buff!
    assert_eq!(evaluate_xdp_packet_filter(&eth_pkt, 1, 7001), XdpAction::Drop);
    // Non-trading SSH port (22) -> XDP_PASS untouched
    assert_eq!(evaluate_xdp_packet_filter(&eth_pkt, 1, 22), XdpAction::Pass);

    // UMEM slab allocation + zero-copy frame slicing
    let mut umem = AfXdpUmem::allocate(AfXdpUmemConfig {
        frame_size: 2048,
        num_frames: 64,
        ..Default::default()
    })
    .unwrap();
    let addr = umem.alloc_frame_addr().unwrap();
    umem.frame_slice_mut(addr, 4).unwrap().copy_from_slice(b"FIX!");
    assert_eq!(
        umem.frame_slice(XdpDesc { addr, len: 4, options: 0 }),
        Some(&b"FIX!"[..])
    );

    // Phase C7: Unified WireTransport across SimNic, DPDK, and Solarflare ef_vi CTPIO
    let (mut client_nic, mut gw_nic) = SimNicTransport::pair();
    client_nic.tx_frame_inline(b"8=FIX.4.4").unwrap();
    let mut received = Vec::new();
    let n = gw_nic.poll_rx_burst(8, |bytes, _tsc| received.extend_from_slice(bytes));
    assert_eq!(n, 1);
    assert_eq!(received, b"8=FIX.4.4");

    let mut dpdk = DpdkTransport::new(DpdkPortConfig::default());
    assert_eq!(dpdk.transport_name(), "dpdk_userspace_poll");
    assert_eq!(dpdk.tx_frame_inline(b"PING").unwrap(), 4);

    let mut guard = CtpioInOrderGuard::new(256, true);
    assert_eq!(guard.select_tx_mode(128), EfViTxMode::CtpioCutThrough);
    // Second concurrent frame while first in-flight -> safe DMA fallback (prevents CTPIO poison!)
    assert_eq!(guard.select_tx_mode(128), EfViTxMode::DmaFallback);
    guard.on_tx_completion();
    assert_eq!(guard.select_tx_mode(128), EfViTxMode::CtpioCutThrough);
    assert_eq!(guard.select_tx_mode(512), EfViTxMode::DmaFallback); // > 256B threshold

    let mut efvi = EfViTransport::new(EfViConfig::default());
    assert_eq!(efvi.tx_frame_inline(b"8=FIX.4.4").unwrap(), 9);
    assert_eq!(efvi.last_tx_mode, Some(EfViTxMode::CtpioCutThrough));
}

// =========================================================================
// Phase C8: Hardware-Attested Zero-Trust Risk Enclave & Tamper Rejection
// =========================================================================
#[test]
fn test_c8_hardware_attestation_enclave_seals_wal_and_rejects_tamper() {
    assert_eq!(
        hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let key = [0x42u8; 32];
    let enclave = AttestationEnclave::new(key, b"FINGATE_RELEASE_BINARY_V2");
    let risk_cfg_json = br#"{"account":"ALPHA","max_qty":1000,"max_notional":50000000}"#;

    let dir = Path::new("target/test_c8_attest_wal");
    let _ = fs::remove_dir_all(dir);
    let wal_path = dir.join("attested.wal");
    let mut wal = WriteAheadLog::open(&wal_path, SyncMode::None).unwrap();
    wal.append(1, 1000, 0, b"ORDER-1").unwrap();
    let wal_hash_before_anchor = wal.last_hash();

    let quote = enclave
        .seal_wal_anchor(&mut wal, 2, 2000, risk_cfg_json)
        .unwrap();

    // Verify authentic quote passes
    assert!(enclave
        .verify_quote(&quote, risk_cfg_json, &wal_hash_before_anchor)
        .is_ok());

    // Tamper 1 byte of risk config (changing max_qty 1000 -> 9000) -> MUST FAIL!
    let tampered_cfg = br#"{"account":"ALPHA","max_qty":9000,"max_notional":50000000}"#;
    assert!(enclave
        .verify_quote(&quote, tampered_cfg, &wal_hash_before_anchor)
        .is_err());

    // Tamper 1 bit of WAL chain root -> MUST FAIL!
    let mut tampered_wal_hash = wal_hash_before_anchor;
    tampered_wal_hash[0] ^= 0x01;
    assert!(enclave
        .verify_quote(&quote, risk_cfg_json, &tampered_wal_hash)
        .is_err());

    // Verify WAL anchor record persisted with WAL_FLAG_ATTESTATION_ANCHOR
    let rec = wal.read_by_seq(2).unwrap().unwrap();
    assert_eq!(rec.header.flags, WAL_FLAG_ATTESTATION_ANCHOR);

    // Attach quote to ComplianceEvidencePack
    let mut pack = ComplianceEvidencePack::new("HEAD", "fingate", 1000);
    pack.attach_hardware_attestation(quote.clone());
    assert_eq!(pack.attestation_quote, Some(quote));

    let _ = fs::remove_dir_all(dir);
}

// =========================================================================
// Phase C9: BlueField-3 DPU DMA Ring & Autonomous Dead-Man Host-Crash COD
// =========================================================================
#[test]
fn test_c9_dpu_dma_vault_and_autonomous_host_crash_cancels() {
    let (mut host, dpu_rx) = create_host_dpu_channel(1_000_000);
    let mut dpu = DpuCompanionAgent::new(dpu_rx, 2_500_000); // 2.5 ms dead-man timeout

    // Host submits 25 approved orders + fills 5 of them (20 remain open)
    for i in 1..=25u64 {
        let wire = format!("FG-DPU-{:06}", i);
        let slot = DpuTelemetrySlot::new_signed(
            i,
            1_000_000 + i * 1_000,
            10_000 + i,
            95_000,
            10,
            0,
            1,
            b'D',
            DPU_VERDICT_APPROVED,
            &wire,
        );
        host.push_telemetry(slot).unwrap();
    }
    for i in 1..=5u64 {
        let wire = format!("FG-DPU-{:06}", i);
        let fill = DpuTelemetrySlot::new_signed(
            100 + i,
            1_100_000 + i * 1_000,
            10_000 + i,
            95_000,
            10,
            0,
            1,
            b'8',
            DPU_VERDICT_FILLED,
            &wire,
        );
        host.push_telemetry(fill).unwrap();
    }
    host.pulse_heartbeat(1_500_000);

    // DPU polls while host is healthy -> 0 cancels emitted, 30 slots CRC-verified, 20 orders tracked
    assert_eq!(dpu.poll_once(2_000_000), 0);
    assert_eq!(host.ctrl.dpu_slots_verified.load(Ordering::Relaxed), 30);
    assert_eq!(host.ctrl.dpu_crc_errors.load(Ordering::Relaxed), 0);
    assert_eq!(dpu.open_working_orders.len(), 20);

    // Host suffers catastrophic kernel panic / misses heartbeat (> 2.5 ms elapsed: 4_500_000 - 1_500_000 = 3.0 ms)
    host.simulate_host_crash();
    let cancels_emitted = dpu.poll_once(4_500_000);

    // DPU autonomously emitted 1 Mass Cancel (35=q) + 20 individual OrderCancelRequests (35=F) = 21 frames!
    assert_eq!(cancels_emitted, 21);
    assert!(host.ctrl.dpu_dead_man_triggered.load(Ordering::SeqCst));
    for frame in &dpu.emitted_cancel_frames {
        let view = FixWireView::parse_and_validate(frame)
            .expect("every DPU-synthesized cancel frame must be valid FIX 4.4");
        assert!(matches!(view.msg_type(), Some("q") | Some("F")));
    }
}

// =========================================================================
// Phase C10: Hybrid FPGA BAR0 Seqlock ABI & 4-Cycle Edge Gatekeeper HIL
// =========================================================================
#[test]
fn test_c10_fpga_bar0_seqlock_and_four_cycle_edge_gatekeeper() {
    let bar0 = FpgaBar0Registers::new(
        100,         // max_order_qty
        10_000_000,  // max_order_notional
        90_000,      // price_collar_min
        100_000,     // price_collar_max
        3,           // gcra_max_ops_window (3 orders per window)
        100,         // gcra_window_cycles
    );
    let snap = bar0.read_snapshot();
    assert_eq!(snap.magic_ver, BAR0_MAGIC_VER);
    assert_eq!(snap.epoch_seq % 2, 0);

    let mut fpga = FpgaEdgeGatekeeperModel::new();

    // 1. Valid order passes in exact 4 clock cycles (16 ns @ 250 MHz)
    let (v1, cyc, ns) = fpga.evaluate_order(&bar0, 10, 95_000);
    assert_eq!(v1, FpgaGateVerdict::Pass);
    assert_eq!(cyc, 4);
    assert_eq!(ns, 16);

    // 2. Fat-finger Qty (> 100) dropped at silicon edge
    let (v_qty, _, _) = fpga.evaluate_order(&bar0, 500, 95_000);
    assert_eq!(v_qty, FpgaGateVerdict::DropMaxQty);

    // 3. Price collar breach (105,000 > 100,000) dropped at silicon edge
    let (v_col, _, _) = fpga.evaluate_order(&bar0, 10, 105_000);
    assert_eq!(v_col, FpgaGateVerdict::DropPriceCollar);

    // 4. Notional breach (100 * 100,000 = 10M ok, tighten BAR0 via atomic seqlock to 5M!)
    bar0.publish_limits(100, 5_000_000, 90_000, 100_000, 3, 100);
    assert_eq!(bar0.read_snapshot().epoch_seq, 4);
    let (v_not, _, _) = fpga.evaluate_order(&bar0, 60, 95_000); // 5.7M > 5M
    assert_eq!(v_not, FpgaGateVerdict::DropMaxNotional);

    // 5. Hardware GCRA rate window (orders #2 & #3 pass, #4 drops)
    assert_eq!(fpga.evaluate_order(&bar0, 1, 95_000).0, FpgaGateVerdict::Pass);
    assert_eq!(fpga.evaluate_order(&bar0, 1, 95_000).0, FpgaGateVerdict::Pass);
    assert_eq!(fpga.evaluate_order(&bar0, 1, 95_000).0, FpgaGateVerdict::DropGcraRate);

    // 6. Host Rust flips PCIe BAR0 Kill Bit 0 -> subsequent order dropped in 4 cycles
    bar0.trip_silicon_kill_bit();
    let (v_kill, cyc_k, ns_k) = fpga.evaluate_order(&bar0, 1, 95_000);
    assert_eq!(v_kill, FpgaGateVerdict::DropKillBit);
    assert_eq!((cyc_k, ns_k), (4, 16));
    assert_eq!(bar0.read_snapshot().telemetry_dropped_cnt, 5);

    // Sanity check SpscRing wait-free roundtrip
    let (mut tx, mut rx) = SpscRing::<u64, 8>::split();
    tx.try_push(777).unwrap();
    assert_eq!(rx.try_pop(), Some(777));
}
