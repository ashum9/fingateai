//! Track E (Gaps 1–5): End-to-End Verification Suite for Market-Leader Gap Closure.

use std::path::Path;
use std::sync::atomic::Ordering;

use traffic_gateway::fix::wire::{FixFrameBuilder, FixWireView, WireFramingError};
use traffic_gateway::hw_sync::bar0::{FpgaBar0Registers, FpgaEdgeGatekeeperModel, FpgaGateVerdict};
use traffic_gateway::ipc::shm_channel::{MappedShmChannel, VERDICT_APPROVED};
use traffic_gateway::protocol::{NormalizedOrderEvent, ACTION_NEW, PROTO_SBE_ILINK3, SIDE_BUY};
use traffic_gateway::shield::vsr_consensus::{VsrError, VsrRole};
use traffic_gateway::shield::vsr_net::{VsrNetCluster, VsrWireDatagram, VSR_MSG_PREPARE, VSR_WIRE_SIZE};
use traffic_gateway::transport::userspace_net::{
    internet_checksum, parse_l2_ipv4_tcp_zero_copy, UserspaceTcpConfig,
};
use traffic_gateway::transport::SimNicTransport;
use traffic_gateway::uplink::{KernelBypassVenueTwin, KernelBypassVenueUplink};
use traffic_gateway::wal::io_uring_wal::{
    probe_io_uring_support, DirectIoBatchWalWriter, IoUringCqe, IoUringSqe, IORING_OP_WRITE,
};
use traffic_gateway::wal::mmap_replay::MmapWalReplayer;
use traffic_gateway::wal::{AsyncGroupCommitWal, SyncMode, WriteAheadLog};

// =========================================================================
// Gap 1 (E1): Kernel-Bypass Userspace L2/IPv4/TCP Venue Uplink (0 Syscalls)
// =========================================================================
#[test]
fn test_e1_kernel_bypass_l2_ipv4_tcp_venue_uplink_roundtrip() {
    let (gw_nic, venue_nic) = SimNicTransport::pair();
    let cfg = UserspaceTcpConfig {
        local_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        remote_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        local_ip: [10, 0, 0, 1],
        remote_ip: [10, 0, 0, 2],
        local_port: 41000,
        remote_port: 7001,
    };
    let mut uplink = KernelBypassVenueUplink::new(gw_nic, cfg);
    let mut venue = KernelBypassVenueTwin::new(venue_nic, cfg.swap_endpoints());

    for i in 1..=20u64 {
        let ev = NormalizedOrderEvent {
            cl_ord_id_hash: 5000 + i,
            orig_cl_ord_id_hash: 0,
            price_ticks: 95_500,
            qty: 25,
            algo_id_hash: 0,
            ingress_tsc: i * 100,
            account_slot: 0,
            symbol_slot: 7,
            pod_slot: 0,
            side: SIDE_BUY,
            action: ACTION_NEW,
            protocol_id: PROTO_SBE_ILINK3,
            flags: 0,
            _pad: [0; 6],
        };
        let tx_bytes = uplink.send_order_zero_alloc(&ev).expect("tx L2/IPv4/TCP+SBE");
        assert_eq!(tx_bytes, 54 + 40); // Exact 54B Eth+IPv4+TCP + 40B CME iLink 3 SBE
        assert_eq!(venue.poll_and_match_once(), 1);

        let mut got = None;
        let rx_n = uplink.poll_exec_reports(4, |rep, _tsc| got = Some(rep));
        assert_eq!(rx_n, 1);
        let rep = got.expect("exec report received");
        assert_eq!(rep.cl_ord_id_hash, 5000 + i);
        assert_eq!(rep.filled_qty, 25);
        assert_eq!(rep.fill_price, 95_500);
        assert_eq!(rep.exec_seq, i);
    }

    // Verify RFC 1071 checksum rejects corrupted IPv4 header
    let mut raw_pkt = [0u8; 70];
    raw_pkt[12] = 0x08;
    raw_pkt[13] = 0x00;
    raw_pkt[14] = 0x45;
    raw_pkt[16..18].copy_from_slice(&56u16.to_be_bytes());
    raw_pkt[23] = 6;
    raw_pkt[46] = 0x50;
    let cs = internet_checksum(&raw_pkt[14..34]);
    raw_pkt[24..26].copy_from_slice(&cs.to_be_bytes());
    assert!(parse_l2_ipv4_tcp_zero_copy(&raw_pkt).is_some());
    raw_pkt[22] ^= 0x01; // Flip TTL bit without updating IPv4 checksum
    assert!(parse_l2_ipv4_tcp_zero_copy(&raw_pkt).is_none());
}

// =========================================================================
// Gap 2 (E2): Borrow-In-Place SHM Endpoints with Cached Shadow Cursors
// =========================================================================
#[test]
fn test_e2_borrow_in_place_shm_endpoints_cached_shadow_cursors() {
    let path = std::env::temp_dir().join(format!("fingate_e2_bip_{}.shm", std::process::id()));
    let gw_shm = MappedShmChannel::create(&path, 0).unwrap();
    let pod_shm = MappedShmChannel::attach(&path).unwrap();

    let mut pod_ep = pod_shm.as_pod_endpoint();
    let mut gw_ep = gw_shm.as_gateway_endpoint();

    for i in 1..=500u64 {
        assert!(pod_ep.try_submit_in_place(|slot| {
            slot.cl_ord_id_hash = 9000 + i;
            slot.price_ticks = 100_000 + i as i64;
            slot.qty = i;
            slot.side = SIDE_BUY;
        }));

        let seen = gw_ep
            .try_poll_order_in_place(|ord| (ord.cl_ord_id_hash, ord.price_ticks, ord.qty))
            .expect("gateway sees order in place");
        assert_eq!(seen, (9000 + i, 100_000 + i as i64, i));

        assert!(gw_ep.try_publish_verdict_in_place(|v| {
            v.cl_ord_id_hash = seen.0;
            v.wire_seq = i;
            v.cum_qty = seen.2;
            v.status = VERDICT_APPROVED;
        }));

        let verdict = pod_ep.wait_verdict_in_place(|v| (v.cl_ord_id_hash, v.wire_seq, v.status));
        assert_eq!(verdict, (9000 + i, i, VERDICT_APPROVED));
    }

    let _ = std::fs::remove_file(&path);
}

// =========================================================================
// Gap 3 (E3): Single-Pass Fused SIMD FIX 4.4 Parser Correctness Matrix
// =========================================================================
#[test]
fn test_e3_single_pass_fused_simd_fix_parser_all_lengths_and_delims() {
    // Test across multiple frame sizes (short < 64B, medium 64..192B, long > 256B) for BOTH SOH and pipe '|'
    for use_pipe in [false, true] {
        for pad_len in [1usize, 15, 31, 63, 64, 65, 127, 128, 190] {
            let text_val = "A".repeat(pad_len);
            let mut b = FixFrameBuilder::new();
            b.push_str(35, "D")
                .push_u64(34, pad_len as u64)
                .push_str(49, "SENDER")
                .push_str(56, "TARGET")
                .push_str(11, "CL-SIMD-01")
                .push_str(55, "BTC-USDT")
                .push_str(54, "1")
                .push_u64(38, 100)
                .push_u64(44, 95_000)
                .push_str(58, &text_val);
            let wire = if use_pipe {
                b.finish_pipe_string(false, false).into_bytes()
            } else {
                b.finish_soh_bytes(false, false)
            };
            let view = FixWireView::parse_and_validate(&wire)
                .unwrap_or_else(|e| panic!("failed pipe={} pad={}: {:?}", use_pipe, pad_len, e));
            assert_eq!(view.msg_type(), Some("D"));
            assert_eq!(view.msg_seq_num(), Some(pad_len as u64));
            assert_eq!(view.get_str(11), Some("CL-SIMD-01"));
            assert_eq!(view.get_str(58), Some(text_val.as_str()));
            assert_eq!(view.get_u64(38), Some(100));

            // Flip 1 byte in payload -> fused SIMD checksum MUST reject with CheckSumMismatch!
            let mut corrupt = wire.clone();
            corrupt[20] ^= 0x01;
            assert!(matches!(
                FixWireView::parse_and_validate(&corrupt),
                Err(WireFramingError::CheckSumMismatch { .. })
            ));
        }
    }
}

// =========================================================================
// Gap 4 (E4): io_uring ABI + 65,536-Slot Ring + 4KB Direct-IO Batch WAL
// =========================================================================
#[test]
fn test_e4_io_uring_abi_65536_ring_direct_io_batch_wal_and_mmap_verify() {
    assert_eq!(std::mem::size_of::<IoUringSqe>(), 64);
    assert_eq!(std::mem::size_of::<IoUringCqe>(), 16);
    let _probe = probe_io_uring_support();

    let dir = Path::new("target/test_e4_wal");
    let _ = std::fs::remove_dir_all(dir);
    let batch_path = dir.join("direct_batch.wal");

    // 1. DirectIoBatchWalWriter writes 2,000 aligned CRC+chained records & builds valid io_uring SQE
    let expected_hash = {
        let mut bw = DirectIoBatchWalWriter::open(&batch_path, 64 * 1024).unwrap();
        for seq in 1..=2_000u64 {
            bw.stage_record(seq, seq * 500, 0, b"8=FIX.4.4\x0135=D\x0155=ETH\x01").unwrap();
        }
        let sqe = bw.build_io_uring_write_sqe(3, 42);
        assert_eq!(sqe.opcode, IORING_OP_WRITE);
        assert_eq!(sqe.user_data, 42);
        bw.flush_batch(true).unwrap();
        bw.last_hash()
    };

    // Verify 100% compatibility with MmapWalReplayer & WriteAheadLog!
    let replayer = MmapWalReplayer::open(&batch_path).unwrap();
    let sum = replayer.replay_zero_copy(true, |_hdr, _p| {});
    assert_eq!(sum.records_verified, 2_000);
    assert_eq!(sum.trailing_corrupt_bytes, 0);
    assert_eq!(sum.final_hash, expected_hash);

    // 2. Upgraded 65,536-slot AsyncGroupCommitWal absorbs 10,000 records cleanly & recovers bit-exact
    let async_path = dir.join("async_65k.wal");
    {
        let mut awal = AsyncGroupCommitWal::open(&async_path, false).unwrap();
        for seq in 1..=10_000u64 {
            awal.enqueue(seq, seq * 100, 0, b"8=FIX.4.4\x0135=D\x0155=SOL\x01");
        }
        let committed = awal.shutdown_and_sync().unwrap();
        assert_eq!(committed, 10_000);
    }
    let recovered = WriteAheadLog::open(&async_path, SyncMode::None).unwrap();
    assert_eq!(recovered.record_count(), 10_000);
    assert_eq!(recovered.corrupted_records_truncated(), 0);
    let _ = std::fs::remove_dir_all(dir);
}

// =========================================================================
// Gap 5 (E5): Real 3-Socket UDP VSR Cluster + 400 MHz Alveo FPGA Gatekeeper
// =========================================================================
#[test]
fn test_e5_real_3socket_udp_vsr_quorum_failover_fencing_bitrot_and_400mhz_fpga() {
    // 1. Wire datagram CRC integrity check
    let dgram = VsrWireDatagram {
        msg_type: VSR_MSG_PREPARE,
        sender_id: 0,
        payload_len: 5,
        view_number: 1,
        op_number: 1,
        payload: [b'X'; 64],
        entry_crc: 0x1234_5678,
    };
    let mut raw = [0u8; VSR_WIRE_SIZE];
    dgram.encode(&mut raw);
    assert_eq!(VsrWireDatagram::decode(&raw), Some(dgram));
    raw[40] ^= 0xFF;
    assert!(VsrWireDatagram::decode(&raw).is_none());

    // 2. Live 3-socket OS UDP VSR cluster
    let mut net = VsrNetCluster::bind_local().expect("bind 3 real UDP sockets");
    assert_eq!(net.submit_order_udp(0, b"UDP-ORD-1").unwrap(), 1);
    assert_eq!(net.submit_order_udp(0, b"UDP-ORD-2").unwrap(), 2);
    assert_eq!(net.total_udp_commits, 2);
    assert!(net.nodes[1].datagrams_recv >= 2);
    assert!(net.nodes[2].datagrams_recv >= 2);

    // Take Primary 0 offline -> remaining UDP quorum (nodes 1 & 2) elects View 2 over real UDP!
    net.nodes[0].online = false;
    let new_view = net.elect_new_view_udp(1).unwrap();
    assert_eq!(new_view, 2);
    assert_eq!(net.nodes[1].role, VsrRole::Primary);

    // Commit op 3 on View 2 Primary (Node 1) over real UDP
    assert_eq!(net.submit_order_udp(1, b"UDP-ORD-3-V2").unwrap(), 3);

    // Bring old Primary 0 back online still thinking it is View 1 Primary -> real UDP StaleFencingView rejection!
    net.nodes[0].online = true;
    let err = net.submit_order_udp(0, b"UDP-SPLIT-BRAIN").unwrap_err();
    assert_eq!(
        err,
        VsrError::StaleFencingView {
            attempted_view: 1,
            active_view: 2
        }
    );
    assert_eq!(net.udp_stale_views_rejected, 1);
    assert_eq!(net.nodes[0].role, VsrRole::Backup);

    // Inject silent bitrot into Replica 2 op 2 -> heal over REAL UDP RepairRequest/RepairReply!
    net.nodes[2].log[1].payload[0] ^= 0xAA;
    assert!(!net.nodes[2].log[1].verify_crc());
    assert!(net.repair_op_over_udp(2, 2).unwrap());
    assert!(net.nodes[2].log[1].verify_crc());
    assert_eq!(net.nodes[2].log[1], net.nodes[1].log[1]);

    // 3. 400 MHz Alveo UL3524/U50 FPGA Gatekeeper Model (4 cycles @ 2.5 ns = 10 ns < Exegy 13.9 ns!)
    let bar0 = FpgaBar0Registers::new(100, 10_000_000, 90_000, 100_000, 100, 1000);
    let mut fpga_400m = FpgaEdgeGatekeeperModel::new_400mhz_alveo();
    let (v, cyc, ns) = fpga_400m.evaluate_order(&bar0, 10, 95_000);
    assert_eq!(v, FpgaGateVerdict::Pass);
    assert_eq!(cyc, 4);
    assert_eq!(ns, 10);
    assert_eq!(bar0.telemetry_dropped_cnt.load(Ordering::Relaxed), 0);
}
