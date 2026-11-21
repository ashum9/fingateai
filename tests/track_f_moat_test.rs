//! Track F (Option 3 + Engineering Moat): Offline Hermetic Verification Suite.

use traffic_gateway::attestation::{hex_encode, hmac_sha256};
use traffic_gateway::fix::wire::{FixFrameBuilder, FixWireView, WireFramingError};
use traffic_gateway::hw_sync::bar0::{FpgaBar0Registers, FpgaEdgeGatekeeperModel, FpgaGateVerdict};
use traffic_gateway::risk::engine::{AccountRiskConfig, PreTradeRiskEngine};
use traffic_gateway::transport::af_xdp::{AfXdpUmem, AfXdpUmemConfig, AfXdpZeroCopySocket, SockaddrXdp, XdpUmemReg};
use traffic_gateway::uplink::testnet_bridge::{
    build_signed_binance_order, parse_price_whole_and_cents, BinanceTestnetBridge,
    LiveTestnetMarketSnapshot,
};
use traffic_gateway::wal::io_uring_wal::{
    IoCqringOffsets, IoSqringOffsets, IoUringCqe, IoUringParams, IoUringSqe, LinuxIoUringEngine,
};

#[test]
fn test_f1_binance_official_hmac_vector_price_parser_and_live_collar_sync() {
    // 1. Official Binance Spot API documentation HMAC-SHA256 reference vector!
    let secret = b"NhqPtmdSJYdKjVHjA7PZj4Mge3R5YNiP1e3UZjInClVN65XAbvqqM6A7H5fATj0j";
    let query = b"symbol=LTCBTC&side=BUY&type=LIMIT&timeInForce=GTC&quantity=1&price=0.1&recvWindow=5000&timestamp=1499827319559";
    let mac = hmac_sha256(secret, query);
    assert_eq!(
        hex_encode(&mac),
        "c8db56825ae71d6d79447849e617115f4a920fa2acdcab2b053c4b2838bd6b71"
    );

    let signed = build_signed_binance_order("BTCUSDT", "BUY", "0.01", "58182.50", 1795262576151, secret);
    assert_eq!(signed.hmac_sha256_hex.len(), 64);
    assert!(signed.full_signed_body.contains("&signature="));

    // 2. Exact fixed-point ASCII decimal parser (no float drift)
    assert_eq!(parse_price_whole_and_cents("58182.59000000").unwrap(), (58_182, 5_818_259));
    assert_eq!(parse_price_whole_and_cents("95000").unwrap(), (95_000, 9_500_000));
    assert_eq!(parse_price_whole_and_cents("0.05").unwrap(), (0, 5));

    // 3. Live snapshot syncs BOTH PreTradeRiskEngine AND PCIe FPGA BAR0 collars atomically
    let snap = LiveTestnetMarketSnapshot {
        symbol: "BTCUSDT".to_string(),
        exchange_server_time_ms: 1795262576151,
        local_clock_skew_ms: -12,
        price_whole_usd: 58_182,
        price_cents: 5_818_259,
        raw_price_str: "58182.59000000".to_string(),
    };
    let mut risk = PreTradeRiskEngine::new();
    let acc = risk.register_account(AccountRiskConfig {
        account_id: "TESTNET_ACC".to_string(),
        trading_group_id: 1,
        gross_credit_limit: 50_000_000,
        gcra_tau_ns: 100,
        gcra_burst_limit_ns: 1_000_000_000,
    });
    let bar0 = FpgaBar0Registers::new(10, 1_000_000, 1, 2, 100, 1000);
    let (min_px, max_px) = BinanceTestnetBridge::sync_collars_from_snapshot(
        &snap,
        1,
        50,
        10_000_000,
        500, // +/- 5% collar around $58,182 -> [$55,273, $61,091]
        &mut risk,
        &bar0,
    );
    assert_eq!(min_px, 58_182 - (58_182 * 500) / 10_000);
    assert_eq!(max_px, 58_182 + (58_182 * 500) / 10_000);

    // Order inside live collar passes BOTH Rust Risk Engine & 400 MHz FPGA Gatekeeper!
    risk.check_order_slot(acc, 101, 1, true, 58_200, 5, 1_000_000).unwrap();
    let mut fpga = FpgaEdgeGatekeeperModel::new_400mhz_alveo();
    assert_eq!(fpga.evaluate_order(&bar0, 5, 58_200), (FpgaGateVerdict::Pass, 4, 10));

    // Order outside live collar ($70,000 > $61,091) rejected on BOTH Rust Risk & FPGA Silicon!
    assert!(risk.check_order_slot(acc, 102, 1, true, 70_000, 5, 2_000_000).is_err());
    assert_eq!(
        fpga.evaluate_order(&bar0, 5, 70_000).0,
        FpgaGateVerdict::DropPriceCollar
    );
}

#[test]
fn test_f2_linux_io_uring_and_af_xdp_abi_layout_and_platform_probe() {
    assert_eq!(std::mem::size_of::<IoUringSqe>(), 64);
    assert_eq!(std::mem::size_of::<IoUringCqe>(), 16);
    assert_eq!(std::mem::size_of::<IoSqringOffsets>(), 40);
    assert_eq!(std::mem::size_of::<IoCqringOffsets>(), 40);
    assert_eq!(std::mem::size_of::<IoUringParams>(), 120);
    assert_eq!(std::mem::size_of::<SockaddrXdp>(), 16);
    assert_eq!(std::mem::size_of::<XdpUmemReg>(), 32);

    let umem = AfXdpUmem::allocate(AfXdpUmemConfig {
        frame_size: 2048,
        num_frames: 16,
        ..Default::default()
    })
    .unwrap();

    #[cfg(not(target_os = "linux"))]
    {
        assert!(LinuxIoUringEngine::setup(64, false).is_err());
        assert!(AfXdpZeroCopySocket::open_and_bind(1, 0, &umem, 16).is_err());
    }
    #[cfg(target_os = "linux")]
    {
        // On Linux CI, io_uring_setup may succeed or return EPERM in restricted containers; never panic
        let _ = LinuxIoUringEngine::setup(32, false);
        let _ = AfXdpZeroCopySocket::open_and_bind(1, 0, &umem, 16);
    }
}

#[test]
fn test_f3_register_resident_simd_fix_parser_equals_in_value_and_64b_boundaries() {
    // 1. Value containing '=' (e.g. 58=KEY=VAL=1) must parse cleanly without breaking tag scan!
    let mut b = FixFrameBuilder::new();
    b.push_str(35, "D")
        .push_u64(34, 77)
        .push_str(49, "DESK")
        .push_str(56, "VENUE")
        .push_str(11, "CL-EQ-TEST")
        .push_str(58, "K1=V1=V2")
        .push_str(55, "BTCUSDT")
        .push_str(54, "1")
        .push_u64(38, 10)
        .push_u64(44, 58_182);
    let wire = b.finish_soh_bytes(false, false);
    let view = FixWireView::parse_and_validate(&wire).expect("value with '=' must parse");
    assert_eq!(view.get_str(58), Some("K1=V1=V2"));
    assert_eq!(view.get_str(55), Some("BTCUSDT"));
    assert_eq!(view.get_u64(44), Some(58_182));

    // 2. Sweep every exact padding length around 64B and 128B SIMD word boundaries (55..72, 118..136)
    for pad in (55..=72).chain(118..=136) {
        let mut fb = FixFrameBuilder::new();
        let txt = "X".repeat(pad);
        fb.push_str(35, "D")
            .push_u64(34, pad as u64)
            .push_str(11, "BOUNDARY")
            .push_str(58, &txt)
            .push_u64(38, 99);
        let raw = fb.finish_soh_bytes(false, false);
        let v = FixWireView::parse_and_validate(&raw)
            .unwrap_or_else(|e| panic!("64B boundary pad={} failed: {:?}", pad, e));
        assert_eq!(v.get_str(58), Some(txt.as_str()));
        assert_eq!(v.get_u64(38), Some(99));
    }

    // 3. Malformed missing '=' in body must fail with MalformedTagField
    let bad_body = b"35=D\x0134=1\x01BADFIELD\x01";
    let mut bad = Vec::new();
    bad.extend_from_slice(format!("8=FIX.4.4\x019={}\x01", bad_body.len()).as_bytes());
    bad.extend_from_slice(bad_body);
    let cs: u8 = bad.iter().fold(0u8, |a, &x| a.wrapping_add(x));
    bad.extend_from_slice(format!("10={:03}\x01", cs).as_bytes());
    assert_eq!(
        FixWireView::parse_and_validate(&bad).unwrap_err(),
        WireFramingError::MalformedTagField
    );

    // 4. Infinite-uptime O(1) backward-shift reclamation on a tiny 64-slot OrderLifecycleFsm slab
    let mut fsm = traffic_gateway::oms::order_fsm::OrderLifecycleFsm::with_capacity(64);
    for i in 1..=5_000u64 {
        fsm.submit_new(i, 0, 1, true, 10, 100).expect("slot must always be reclaimed");
        fsm.on_fill(i, 10).unwrap();
        assert!(fsm.reclaim_terminal(i));
    }
    fsm.verify_invariants().unwrap();
}
