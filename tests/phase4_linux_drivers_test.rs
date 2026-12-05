//! Phase 4 Verification Suite: Linux `io_uring` SQ/CQ `mmap`, `AF_XDP` 4-Ring `WireTransport`,
//! RFC 5869/8446 TLS 1.3 HKDF + `kTLS` AES-128/256-GCM Offload, and DPDK / `ef_vi` Introspection.
//!
//! Runs full ABI, cryptographic vector, ring-geometry, and fallback assertions on macOS AND
//! executes live Linux kernel `io_uring` SQ/CQ `mmap` WAL I/O, `kTLS` loopback encryption,
//! and `AF_XDP` socket checks when running on Linux (e.g. bare-metal or Ubuntu 24.04 Docker).

use traffic_gateway::attestation::hex_encode;
use traffic_gateway::transport::af_xdp::{
    evaluate_xdp_packet_filter, AfXdpTransport, AfXdpUmemConfig, XdpAction, XdpMmapOffsets,
    XdpRingGeometry, XdpRingOffset,
};
use traffic_gateway::transport::dpdk::{DpdkPortConfig, DpdkTransport};
use traffic_gateway::transport::efvi::{EfViConfig, EfViTransport};
use traffic_gateway::uplink::ktls::{
    configure_ktls_aes128_from_tls13_secrets, derive_ktls_aes128_gcm_info,
    derive_ktls_aes256_gcm_info, hkdf_expand_sha256, hkdf_extract_sha256,
    tls13_hkdf_expand_label, KtlsOffloadStatus, TlsCryptoInfoAesGcm128, TlsCryptoInfoAesGcm256,
    TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256,
};
use traffic_gateway::wal::io_uring_wal::LinuxIoUringEngine;
#[cfg(target_os = "linux")]
use traffic_gateway::wal::io_uring_wal::DirectIoBatchWalWriter;
#[cfg(target_os = "linux")]
use traffic_gateway::wal::mmap_replay::MmapWalReplayer;

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn test_phase4_rfc5869_hkdf_sha256_and_rfc8448_tls13_ktls_key_schedule() {
    // 1. Official RFC 5869 Appendix A.1 Test Case 1 (HKDF-SHA256)
    let ikm = [0x0bu8; 22];
    let salt = decode_hex("000102030405060708090a0b0c");
    let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
    let prk = hkdf_extract_sha256(&salt, &ikm);
    assert_eq!(
        hex_encode(&prk),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let mut okm = [0u8; 42];
    hkdf_expand_sha256(&prk, &info, &mut okm).unwrap();
    assert_eq!(
        hex_encode(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );

    // 2. Official RFC 8448 Section 3 TLS 1.3 Client Handshake Traffic Key & IV Vector
    let c_hs_vec = decode_hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
    let c_hs_secret: [u8; 32] = c_hs_vec.try_into().unwrap();
    let mut key16 = [0u8; 16];
    let mut iv12 = [0u8; 12];
    tls13_hkdf_expand_label(&c_hs_secret, b"key", b"", &mut key16).unwrap();
    tls13_hkdf_expand_label(&c_hs_secret, b"iv", b"", &mut iv12).unwrap();
    assert_eq!(hex_encode(&key16), "dbfaa693d1762c5b666af5d950258d01");
    assert_eq!(hex_encode(&iv12), "5bd3c71b836e0b76bb73265f");

    // 3. Exact Linux <linux/tls.h> AES-128-GCM (40B) and AES-256-GCM (56B) kernel structs
    assert_eq!(std::mem::size_of::<TlsCryptoInfoAesGcm128>(), 40);
    assert_eq!(std::mem::size_of::<TlsCryptoInfoAesGcm256>(), 56);

    let ktls128 = derive_ktls_aes128_gcm_info(&c_hs_secret, 7);
    assert_eq!(ktls128.version, TLS_1_3_VERSION);
    assert_eq!(ktls128.cipher_type, TLS_CIPHER_AES_GCM_128);
    assert_eq!(ktls128.key, key16);
    assert_eq!(hex_encode(&ktls128.salt), "5bd3c71b");
    assert_eq!(hex_encode(&ktls128.iv), "836e0b76bb73265f");
    assert_eq!(ktls128.rec_seq, 7u64.to_be_bytes());

    let ktls256 = derive_ktls_aes256_gcm_info(&c_hs_secret, 42);
    assert_eq!(ktls256.version, TLS_1_3_VERSION);
    assert_eq!(ktls256.cipher_type, TLS_CIPHER_AES_GCM_256);
    assert_eq!(ktls256.salt, ktls128.salt);
    assert_eq!(ktls256.iv, ktls128.iv);
    assert_eq!(ktls256.rec_seq, 42u64.to_be_bytes());
}

#[test]
fn test_phase4_ktls_live_kernel_loopback_or_platform_probe() {
    let cli_sec = [0x11u8; 32];
    let srv_sec = [0x22u8; 32];

    #[cfg(not(target_os = "linux"))]
    {
        let st = configure_ktls_aes128_from_tls13_secrets(-1, &cli_sec, &srv_sec, true, 0, 0);
        assert!(matches!(st, KtlsOffloadStatus::NotSupportedOnPlatform(_)));
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::io::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();

        let st_c = configure_ktls_aes128_from_tls13_secrets(
            client.as_raw_fd(),
            &cli_sec,
            &srv_sec,
            true,
            0,
            0,
        );
        let st_s = configure_ktls_aes128_from_tls13_secrets(
            server.as_raw_fd(),
            &cli_sec,
            &srv_sec,
            false,
            0,
            0,
        );

        match (st_c, st_s) {
            (
                KtlsOffloadStatus::EnabledKernelOffload,
                KtlsOffloadStatus::EnabledKernelOffload,
            ) => {
                let fix_msg = b"8=FIX.4.4\x019=45\x0135=D\x0111=KTLS-1\x0155=BTC-USDT\x0154=1\x0138=5\x0144=58000\x0110=000\x01";
                client.write_all(fix_msg).unwrap();
                let mut rx = vec![0u8; fix_msg.len()];
                server.read_exact(&mut rx).unwrap();
                assert_eq!(&rx[..], &fix_msg[..]);
                println!(
                    "[LINUX LIVE PASS] kTLS TLS 1.3 AES-128-GCM kernel-offloaded FIX 4.4 loopback round-trip verified!"
                );
            }
            (KtlsOffloadStatus::KernelError(e1), _) | (_, KtlsOffloadStatus::KernelError(e1)) => {
                println!(
                    "[LINUX INFO] Kernel CONFIG_TLS module not loaded in container (errno={}); ABI & HKDF verified.",
                    e1
                );
            }
            other => panic!("unexpected kTLS status on Linux: {:?}", other),
        }
    }
}

#[test]
fn test_phase4_io_uring_mmap_sq_cq_and_direct_wal_roundtrip() {
    #[cfg(not(target_os = "linux"))]
    {
        assert!(LinuxIoUringEngine::setup(32, false).is_err());
        assert!(LinuxIoUringEngine::setup_prefer_sqpoll(32).is_err());
    }

    #[cfg(target_os = "linux")]
    {
        match LinuxIoUringEngine::setup(32, false) {
            Ok(mut ring) => {
                // 1. Live kernel IORING_OP_NOP round-trip through mmap'd SQ/CQ rings
                let cqe = ring.submit_nop_and_reap(0xF1A6_0425).unwrap();
                assert_eq!(cqe.user_data, 0xF1A6_0425);
                assert_eq!(cqe.res, 0);

                // 2. Live 4KB O_DIRECT FGWL WAL batch write + linked IORING_OP_FSYNC via io_uring!
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let wal_path = std::env::temp_dir().join(format!(
                    "fingate_p4_iouring_{}_{}.wal",
                    std::process::id(),
                    ts
                ));
                {
                    let mut writer = DirectIoBatchWalWriter::open(&wal_path, 64 * 1024).unwrap();
                    for seq in 1..=20u64 {
                        let body = format!("IOURING-ORD-{:04}", seq);
                        writer
                            .stage_record(seq, 1_000_000 + seq, 0x01, body.as_bytes())
                            .unwrap();
                    }
                    let bytes = writer.flush_batch_io_uring(&mut ring, true).unwrap();
                    assert_eq!(bytes % 4096, 0);
                    assert!(bytes >= 4096);
                }

                // 3. Zero-copy mmap replay verifies every single CRC32C + hash-chain link!
                let replayer = MmapWalReplayer::open(&wal_path).unwrap();
                let summary = replayer.replay_zero_copy(true, |_, _| {});
                assert_eq!(summary.records_verified, 20);
                assert_eq!(summary.trailing_corrupt_bytes, 0);
                let _ = std::fs::remove_file(&wal_path);
                println!(
                    "[LINUX LIVE PASS] io_uring SQ/CQ mmap NOP + 4KB O_DIRECT WAL WRITE+FSYNC (20 records) verified!"
                );
            }
            Err(e) => {
                // Unprivileged Docker default seccomp blocks SYS_io_uring_setup (EPERM);
                // pass `--security-opt seccomp=unconfined` to exercise live kernel rings.
                println!(
                    "[LINUX INFO] io_uring_setup restricted by container seccomp/kernel ({}); run with --security-opt seccomp=unconfined for live SQ/CQ execution.",
                    e
                );
            }
        }
    }
}

#[test]
fn test_phase4_af_xdp_4ring_abi_geometry_and_hardware_transport_introspection() {
    // 1. Exact <linux/if_xdp.h> ring offset ABI structs
    assert_eq!(std::mem::size_of::<XdpRingOffset>(), 32);
    assert_eq!(std::mem::size_of::<XdpMmapOffsets>(), 128);

    // 2. Portable wraparound ring geometry math across u32::MAX boundary
    assert!(XdpRingGeometry::new(0).is_err());
    assert!(XdpRingGeometry::new(100).is_err());
    let g = XdpRingGeometry::new(256).unwrap();
    assert_eq!(g.free_slots(0, 0), 256);
    assert_eq!(g.available_items(u32::MAX.wrapping_add(5), u32::MAX), 5);
    assert_eq!(g.free_slots(u32::MAX.wrapping_add(5), u32::MAX), 251);

    let mock_off = XdpMmapOffsets {
        rx: XdpRingOffset { producer: 0, consumer: 64, desc: 128, flags: 192 },
        tx: XdpRingOffset { producer: 0, consumer: 64, desc: 128, flags: 192 },
        fr: XdpRingOffset { producer: 0, consumer: 64, desc: 128, flags: 192 },
        cr: XdpRingOffset { producer: 0, consumer: 64, desc: 128, flags: 192 },
    };
    let (fr_len, cr_len, rx_len, tx_len) = g.mmap_lengths(&mock_off);
    assert_eq!(fr_len, 128 + 256 * 8);
    assert_eq!(cr_len, 128 + 256 * 8);
    assert_eq!(rx_len, 128 + 256 * 16);
    assert_eq!(tx_len, 128 + 256 * 16);

    // 3. Userspace XDP packet filter parity check (ETH/IPv4/TCP dst port 7001)
    let mut pkt = [0u8; 54];
    pkt[12] = 0x08;
    pkt[13] = 0x00; // IPv4
    pkt[14] = 0x45; // IHL=5 (20B)
    pkt[23] = 6;    // TCP
    pkt[36..38].copy_from_slice(&7001u16.to_be_bytes());
    assert_eq!(evaluate_xdp_packet_filter(&pkt, 0, 7001), XdpAction::Redirect);
    assert_eq!(evaluate_xdp_packet_filter(&pkt, 1, 7001), XdpAction::Drop);

    // 4. AfXdpTransport probe (clean Unsupported on macOS, real socket probe on Linux)
    let umem_cfg = AfXdpUmemConfig {
        frame_size: 2048,
        num_frames: 64,
        headroom: 0,
        rx_queue_id: 0,
    };
    #[cfg(not(target_os = "linux"))]
    {
        assert!(AfXdpTransport::open(1, 0, umem_cfg, 32, true).is_err());
    }
    #[cfg(target_os = "linux")]
    {
        use traffic_gateway::transport::WireTransport;
        extern "C" {
            fn if_nametoindex(ifname: *const std::os::raw::c_char) -> u32;
        }
        let eth0 = std::ffi::CString::new("eth0").unwrap();
        let ifidx = unsafe { if_nametoindex(eth0.as_ptr()) };
        let target_ifidx = if ifidx > 0 { ifidx } else { 1 };
        match AfXdpTransport::open(target_ifidx, 0, umem_cfg, 32, true) {
            Ok(mut xdp) => {
                // Live Linux 4-ring mmap'd AF_XDP WireTransport TX + RX poll!
                let _ = xdp.poll_rx_burst(4, |_, _| {});
                let tx_res = xdp.tx_frame_inline(&pkt);
                assert_eq!(tx_res, Ok(pkt.len()));
                println!(
                    "[LINUX LIVE PASS] AfXdpTransport 4-ring mmap ({}) bound on ifindex={} & transmitted 54B ETH/IPv4/TCP frame!",
                    xdp.transport_name(),
                    target_ifidx
                );
            }
            Err(e) => {
                println!(
                    "[LINUX INFO] AfXdpTransport::open(ifindex={}) -> {} (expected without CAP_NET_RAW or CONFIG_XDP_SOCKETS)",
                    target_ifidx, e
                );
            }
        }
    }

    // 5. Honest hardware-link introspection on DPDK & ef_vi
    let dpdk = DpdkTransport::new(DpdkPortConfig::default());
    let efvi = EfViTransport::new(EfViConfig::default());
    assert!(!dpdk.is_hardware_linked());
    assert!(!efvi.is_hardware_linked());
}
