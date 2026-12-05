//! Comprehensive Month 2 Integration Test Suite.

use std::fs;
use std::path::Path;
use traffic_gateway::fix::wire::{FixFrameBuilder, FixWireView};
use traffic_gateway::venue::binance::{BinanceSpotTwin, BinanceTwinConfig};
use traffic_gateway::venue::cme::{
    CmeIlinkTwin, TEMPLATE_ESTABLISH, TEMPLATE_NEGOTIATE, TEMPLATE_RETRANSMIT_REQUEST,
};
use traffic_gateway::venue::coinbase::{CoinbaseTwin, CoinbaseTwinConfig};
use traffic_gateway::venue::nse::{NseIndiaTwin, NseTwinConfig, SEBI_ALGO_TAG};
use traffic_gateway::venue::pcap::PcapWriter;
use traffic_gateway::wal::{SyncMode, WriteAheadLog, WAL_MAGIC};

#[test]
fn test_month2_wal_append_index_and_range_lookup() {
    let wal_file = Path::new("target/test_wal/test_seq.wal");
    let _ = fs::remove_file(wal_file);

    let mut wal = WriteAheadLog::open(wal_file, SyncMode::None).unwrap();
    let msg1 = b"8=FIX.4.4|9=20|35=0|34=1|10=001|";
    let msg2 = b"8=FIX.4.4|9=20|35=D|34=2|10=002|";
    let msg3 = b"8=FIX.4.4|9=20|35=8|34=3|10=003|";

    wal.append(1, 1000, 0, msg1).unwrap();
    wal.append(2, 2000, 0, msg2).unwrap();
    wal.append(3, 3000, 0, msg3).unwrap();
    wal.flush().unwrap();

    assert_eq!(wal.record_count(), 3);
    assert_eq!(wal.next_seq_num(), 4);

    let r2 = wal.read_by_seq(2).unwrap().expect("Record 2 must exist");
    assert_eq!(r2.header.seq_num, 2);
    assert_eq!(r2.header.magic, WAL_MAGIC);
    assert_eq!(r2.payload, msg2);

    let range = wal.read_range(1, 3).unwrap();
    assert_eq!(range.len(), 3);
    assert_eq!(range[0].1, msg1);
    assert_eq!(range[1].1, msg2);
    assert_eq!(range[2].1, msg3);
}

#[test]
fn test_month2_wal_crash_recovery_truncates_bad_tail() {
    let wal_file = Path::new("target/test_wal/crash_test.wal");
    let _ = fs::remove_file(wal_file);

    let mut wal = WriteAheadLog::open(wal_file, SyncMode::None).unwrap();
    for i in 1..=50 {
        wal.append(i, i * 1000, 0, format!("PAYLOAD_{}", i).as_bytes()).unwrap();
    }
    wal.flush().unwrap();
    drop(wal);

    let valid_len = fs::metadata(wal_file).unwrap().len();

    // Append partial corrupted bytes (simulating sudden power loss during write)
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(wal_file).unwrap();
        f.write_all(b"BROKEN_PARTIAL_BYTES_CORRUPTED").unwrap();
    }

    // Reopen -> must cleanly recover 50 records and truncate to valid_len
    let mut recovered = WriteAheadLog::open(wal_file, SyncMode::None).unwrap();
    assert_eq!(recovered.record_count(), 50);
    assert_eq!(recovered.write_offset(), valid_len);
    assert_eq!(recovered.corrupted_records_truncated(), 1);

    // Can continue appending normally
    recovered.append(51, 51_000, 0, b"PAYLOAD_51").unwrap();
    recovered.flush().unwrap();
    assert_eq!(recovered.record_count(), 51);
}

#[test]
fn test_month2_binance_twin_lockout_and_rate_limits() {
    let mut twin = BinanceSpotTwin::new(BinanceTwinConfig::default());

    // 1. Logon
    let mut b = FixFrameBuilder::new();
    b.push_str(35, "A")
        .push_u64(34, 1)
        .push_str(49, "FINGATE")
        .push_str(56, "BINANCE")
        .push_u64(52, 1000)
        .push_bool(141, true);
    let actions = twin.handle_inbound_fix(&b.finish_soh_bytes(false, false), 1000);
    assert_eq!(actions.len(), 1);

    // 2. Rate limit: 10 allowed, 11th rejected
    for i in 1..=10 {
        let mut b = FixFrameBuilder::new();
        b.push_str(35, "D")
            .push_u64(34, 1 + i)
            .push_str(49, "FINGATE")
            .push_str(56, "BINANCE")
            .push_u64(52, 1050)
            .push_str(11, &format!("ORD-{}", i));
        let acts = twin.handle_inbound_fix(&b.finish_soh_bytes(false, false), 1050);
        assert_eq!(acts.len(), 1);
    }
    assert_eq!(twin.rate_limit_rejects, 0);

    // 11th order in same second -> rejected
    let mut b11 = FixFrameBuilder::new();
    b11.push_str(35, "D")
        .push_u64(34, 12)
        .push_str(49, "FINGATE")
        .push_str(56, "BINANCE")
        .push_u64(52, 1050)
        .push_str(11, "ORD-11");
    let acts11 = twin.handle_inbound_fix(&b11.finish_soh_bytes(false, false), 1050);
    assert_eq!(acts11.len(), 1);
    assert_eq!(twin.rate_limit_rejects, 1);

    // 3. Unclean drop lockout
    twin.trigger_unclean_tcp_drop(2000);
    assert!(twin.is_locked_out(30_000));
    assert!(!twin.is_locked_out(65_000));
}

#[test]
fn test_month2_coinbase_twin_dual_session_and_cod() {
    let mut cb = CoinbaseTwin::new(CoinbaseTwinConfig::default());

    // Order Entry Logon
    let mut b_logon = FixFrameBuilder::new();
    b_logon
        .push_str(35, "A")
        .push_u64(34, 1)
        .push_str(49, "FINGATE")
        .push_str(56, "COINBASE")
        .push_u64(52, 1000)
        .push_str(1128, "9");
    let (oe, _) = cb.handle_inbound_oe(&b_logon.finish_soh_bytes(false, false), 1000);
    assert_eq!(oe.len(), 1);

    // Order Entry -> Dual Replication to Drop-Copy
    let mut b_ord = FixFrameBuilder::new();
    b_ord
        .push_str(35, "D")
        .push_u64(34, 2)
        .push_str(49, "FINGATE")
        .push_str(56, "COINBASE")
        .push_u64(52, 1200)
        .push_str(11, "CB-ORDER-1")
        .push_str(55, "BTC-USD")
        .push_u64(38, 5)
        .push_u64(44, 95000);
    let (oe_acks, dc_acks) = cb.handle_inbound_oe(&b_ord.finish_soh_bytes(false, false), 1200);
    assert_eq!(oe_acks.len(), 1);
    assert_eq!(dc_acks.len(), 1);
    assert_eq!(cb.working_orders.len(), 1);

    // Cancel-on-Disconnect test
    let cod_cancels = cb.check_cancel_on_disconnect(1200 + 35_000);
    assert_eq!(cod_cancels.len(), 1);
    assert_eq!(cb.working_orders.len(), 0);
    assert!(cb.cod_triggered);
}

#[test]
fn test_month2_cme_twin_negotiate_establish_retransmit() {
    let uuid = [7u8; 16];
    let mut cme = CmeIlinkTwin::new(uuid);

    // Negotiate (500)
    let mut neg_pkt = Vec::new();
    neg_pkt.extend_from_slice(&24u16.to_le_bytes());
    neg_pkt.extend_from_slice(&0xEB50u16.to_le_bytes());
    neg_pkt.extend_from_slice(&16u16.to_le_bytes());
    neg_pkt.extend_from_slice(&TEMPLATE_NEGOTIATE.to_le_bytes());
    neg_pkt.extend_from_slice(&8u16.to_le_bytes());
    neg_pkt.extend_from_slice(&1u16.to_le_bytes());
    neg_pkt.extend_from_slice(&uuid);

    let _neg_resp = cme.handle_inbound_packet(&neg_pkt).unwrap();
    assert_eq!(cme.state, traffic_gateway::venue::cme::CmeSessionState::Negotiated { uuid });

    // Establish (503)
    let mut est_pkt = Vec::new();
    est_pkt.extend_from_slice(&28u16.to_le_bytes());
    est_pkt.extend_from_slice(&0xEB50u16.to_le_bytes());
    est_pkt.extend_from_slice(&20u16.to_le_bytes());
    est_pkt.extend_from_slice(&TEMPLATE_ESTABLISH.to_le_bytes());
    est_pkt.extend_from_slice(&8u16.to_le_bytes());
    est_pkt.extend_from_slice(&1u16.to_le_bytes());
    est_pkt.extend_from_slice(&uuid);
    est_pkt.extend_from_slice(&1u32.to_le_bytes());

    let _est_resp = cme.handle_inbound_packet(&est_pkt).unwrap();
    assert_eq!(cme.state, traffic_gateway::venue::cme::CmeSessionState::Established { uuid });

    // Retransmit Request (508)
    let mut ret_pkt = Vec::new();
    ret_pkt.extend_from_slice(&30u16.to_le_bytes());
    ret_pkt.extend_from_slice(&0xEB50u16.to_le_bytes());
    ret_pkt.extend_from_slice(&22u16.to_le_bytes());
    ret_pkt.extend_from_slice(&TEMPLATE_RETRANSMIT_REQUEST.to_le_bytes());
    ret_pkt.extend_from_slice(&8u16.to_le_bytes());
    ret_pkt.extend_from_slice(&1u16.to_le_bytes());
    ret_pkt.extend_from_slice(&uuid);
    ret_pkt.extend_from_slice(&1u32.to_le_bytes()); // from_seq
    ret_pkt.extend_from_slice(&5u16.to_le_bytes()); // count

    let _ret_resp = cme.handle_inbound_packet(&ret_pkt).unwrap();
    assert_eq!(cme.retransmit_requests_served, 1);
}

#[test]
fn test_month2_nse_twin_sebi_mandate_and_kill_switch() {
    let mut nse = NseIndiaTwin::new(NseTwinConfig::default());
    assert!(nse.connect_ip("10.20.1.10"));

    // Missing Tag 1001 -> Reject
    let mut b_bad = FixFrameBuilder::new();
    b_bad
        .push_str(35, "D")
        .push_u64(34, 1)
        .push_str(49, "FINGATE_BROKER")
        .push_str(56, "NSE_FO")
        .push_u64(52, 1000)
        .push_str(11, "BAD-ORD-1");
    let rejs = nse.handle_inbound(&b_bad.finish_soh_bytes(false, false), 1000);
    assert_eq!(rejs.len(), 1);
    assert_eq!(nse.sebi_algo_id_rejects, 1);

    // Valid Tag 1001 -> Accept
    let mut b_good = FixFrameBuilder::new();
    b_good
        .push_str(35, "D")
        .push_u64(34, 2)
        .push_str(49, "FINGATE_BROKER")
        .push_str(56, "NSE_FO")
        .push_u64(52, 1050)
        .push_str(11, "NSE-GOOD-1")
        .push_str(SEBI_ALGO_TAG, "ALGO-NIFTY-ARB-01");
    let acks = nse.handle_inbound(&b_good.finish_soh_bytes(false, false), 1050);
    assert_eq!(acks.len(), 1);

    // Emergency Kill Switch (35=q)
    let mut b_kill = FixFrameBuilder::new();
    b_kill
        .push_str(35, "q")
        .push_u64(34, 3)
        .push_str(49, "FINGATE_BROKER")
        .push_str(56, "NSE_FO")
        .push_u64(52, 1100)
        .push_str(SEBI_ALGO_TAG, "ALGO-NIFTY-ARB-01");
    let cxls = nse.handle_inbound(&b_kill.finish_soh_bytes(false, false), 1100);
    assert_eq!(cxls.len(), 1);
    assert_eq!(nse.kill_switch_cancels, 1);
}

#[test]
fn test_month2_nse_twin_sebi_10_ops_and_rogue_ip_reject() {
    let mut nse = NseIndiaTwin::new(NseTwinConfig::default());

    // 1. Static IP whitelist: rogue IP must be rejected, primary/secondary accepted
    assert!(!nse.connect_ip("192.168.1.99"));
    assert!(nse.active_ip.is_none());
    assert!(nse.connect_ip("10.20.1.10"));
    assert_eq!(nse.active_ip.as_deref(), Some("10.20.1.10"));
    assert!(nse.connect_ip("10.20.1.11"));
    assert_eq!(nse.active_ip.as_deref(), Some("10.20.1.11"));
    assert!(!nse.connect_ip("203.0.113.77"));
    assert!(nse.active_ip.is_none());
    assert!(nse.connect_ip("10.20.1.10"));

    // 2. Submit 10 orders within a 1,000ms window for AlgoID -> all 10 must be accepted
    let base_ms = 10_000u64;
    for i in 1..=10u64 {
        let ts_ms = base_ms + (i - 1) * 50; // 10,000 ..= 10,450 ms (<= 1,000ms span)
        let mut ord = FixFrameBuilder::new();
        ord.push_str(35, "D")
            .push_u64(34, i)
            .push_str(49, "FINGATE_BROKER")
            .push_str(56, "NSE_FO")
            .push_u64(52, ts_ms)
            .push_str(11, &format!("NSE-10OPS-{}", i))
            .push_u64(38, 75)
            .push_str(SEBI_ALGO_TAG, "ALGO-NIFTY-ARB-01");
        let replies = nse.handle_inbound(&ord.finish_soh_bytes(false, false), ts_ms);
        assert_eq!(replies.len(), 1);
        let view = FixWireView::parse_and_validate(&replies[0]).unwrap();
        assert_eq!(view.msg_type(), Some("8"));
        assert_eq!(view.get_str(39), Some("0"), "order {} should be accepted", i);
    }
    assert_eq!(nse.sebi_rate_limit_trips, 0);

    // 3. 11th order within the same 1,000ms window -> must reject with SEBI 10 OPS breach
    let mut ord11 = FixFrameBuilder::new();
    ord11
        .push_str(35, "D")
        .push_u64(34, 11)
        .push_str(49, "FINGATE_BROKER")
        .push_str(56, "NSE_FO")
        .push_u64(52, base_ms + 500)
        .push_str(11, "NSE-10OPS-11")
        .push_u64(38, 75)
        .push_str(SEBI_ALGO_TAG, "ALGO-NIFTY-ARB-01");
    let rej11 = nse.handle_inbound(&ord11.finish_soh_bytes(false, false), base_ms + 500);
    assert_eq!(rej11.len(), 1);
    let view11 = FixWireView::parse_and_validate(&rej11[0]).unwrap();
    assert_eq!(view11.msg_type(), Some("8"));
    assert_eq!(view11.get_str(39), Some("8"));
    assert_eq!(view11.get_str(150), Some("8"));
    let text = view11.get_str(58).expect("reject reason Tag 58 missing");
    assert!(
        text.contains("SEBI: 10 OPS Rate Limit Breached"),
        "unexpected Tag 58 text: {}",
        text
    );
    assert_eq!(nse.sebi_rate_limit_trips, 1);

    // 4. Once oldest timestamp rolls past 1,000ms sliding window, next order succeeds
    let mut ord12 = FixFrameBuilder::new();
    ord12
        .push_str(35, "D")
        .push_u64(34, 12)
        .push_str(49, "FINGATE_BROKER")
        .push_str(56, "NSE_FO")
        .push_u64(52, base_ms + 1_001)
        .push_str(11, "NSE-10OPS-12")
        .push_u64(38, 75)
        .push_str(SEBI_ALGO_TAG, "ALGO-NIFTY-ARB-01");
    let ack12 = nse.handle_inbound(&ord12.finish_soh_bytes(false, false), base_ms + 1_001);
    assert_eq!(ack12.len(), 1);
    let view12 = FixWireView::parse_and_validate(&ack12[0]).unwrap();
    assert_eq!(view12.get_str(39), Some("0"));
    assert_eq!(nse.sebi_rate_limit_trips, 1);
}

#[test]
fn test_month2_pcap_writer_valid_header_and_packets() {
    let pcap_file = Path::new("target/test_pcap/capture.pcap");
    let _ = fs::remove_file(pcap_file);

    let mut pcap = PcapWriter::create(pcap_file).unwrap();
    pcap.write_tcp_packet(1_731_000_000_000_000_000, 10001, 19100, 1, 0, b"8=FIX.4.4|35=A|10=000|").unwrap();
    pcap.write_tcp_packet(1_731_000_000_100_000_000, 19100, 10001, 0, 1, b"8=FIX.4.4|35=A|10=001|").unwrap();

    assert_eq!(pcap.packet_count(), 2);
    let meta = fs::metadata(pcap_file).unwrap();
    assert!(meta.len() > 24 + 16 * 2);

    let bytes = fs::read(pcap_file).unwrap();
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    assert_eq!(magic, traffic_gateway::venue::pcap::PCAP_MAGIC_LE);
}
