//! Integration Tests for Month 1 Deliverables (`src/fix/*`).

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use traffic_gateway::env::SimEnv;
use traffic_gateway::fix::chaos::{
    generate_chaos_scenario_rust, run_tcp_loopback_chaos_session,
};
use traffic_gateway::fix::invariants::grade_trace_result;
use traffic_gateway::fix::session::{Fix44SessionEngine, SessionTraceResult};
use traffic_gateway::fix::wire::{
    FixFrameBuilder, FixTcpDefragmenter, FixWireView, WireFramingError,
};

#[test]
fn test_week1_zero_copy_wire_scanner_and_garbled_detection() {
    let mut b = FixFrameBuilder::new();
    b.push_str(35, "D")
        .push_u64(34, 15)
        .push_str(49, "FINGATE")
        .push_str(56, "BINANCE")
        .push_u64(52, 1000)
        .push_str(11, "ORD-99")
        .push_bool(43, true);

    let valid_wire = b.finish_soh_bytes(false, false);
    let view = FixWireView::parse_and_validate(&valid_wire).expect("Valid wire frame must parse");
    assert_eq!(view.msg_type(), Some("D"));
    assert_eq!(view.msg_seq_num(), Some(15));
    assert_eq!(view.get_str(11), Some("ORD-99"));
    assert_eq!(view.get_bool(43), Some(true));

    // Corrupted CheckSum (10) -> must fail with CheckSumMismatch
    let bad_cs = b.finish_soh_bytes(true, false);
    assert!(matches!(
        FixWireView::parse_and_validate(&bad_cs),
        Err(WireFramingError::CheckSumMismatch { .. })
    ));

    // Corrupted BodyLength (9) -> must fail with BodyLengthMismatch
    let bad_len = b.finish_soh_bytes(false, true);
    assert!(matches!(
        FixWireView::parse_and_validate(&bad_len),
        Err(WireFramingError::BodyLengthMismatch { .. })
    ));
}

#[test]
fn test_week1_tcp_defragmenter_half_frames_and_nagle_coalescing() {
    let mut b1 = FixFrameBuilder::new();
    b1.push_str(35, "0").push_u64(34, 1).push_u64(52, 100);
    let f1 = b1.finish_soh_bytes(false, false);

    let mut b2 = FixFrameBuilder::new();
    b2.push_str(35, "1")
        .push_u64(34, 2)
        .push_u64(52, 200)
        .push_str(112, "PING");
    let f2 = b2.finish_soh_bytes(false, false);

    let mut defrag = FixTcpDefragmenter::new();

    // Feed first 7 bytes of f1 -> no complete frame yet
    assert!(defrag.feed(&f1[..7]).is_empty());
    // Feed rest of f1 + first 10 bytes of f2 -> f1 emitted, f2 buffered
    let mut mid_chunk = Vec::new();
    mid_chunk.extend_from_slice(&f1[7..]);
    mid_chunk.extend_from_slice(&f2[..10]);
    let out1 = defrag.feed(&mid_chunk);
    assert_eq!(out1.len(), 1);
    assert_eq!(out1[0], f1);

    // Feed rest of f2 -> f2 emitted
    let out2 = defrag.feed(&f2[10..]);
    assert_eq!(out2.len(), 1);
    assert_eq!(out2[0], f2);
    assert_eq!(defrag.buffered_bytes(), 0);
}

#[test]
fn test_week2_all_10_canonical_sessionbench_tasks_in_native_rust() {
    let tasks_dir = Path::new("sessionbench/tasks");
    let refs_dir = Path::new("sessionbench/reference");

    let mut entries: Vec<_> = fs::read_dir(tasks_dir)
        .expect("read sessionbench/tasks")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort_by_key(|e| e.file_name());
    assert_eq!(entries.len(), 10);

    for (idx, entry) in entries.iter().enumerate() {
        let task_val: Value =
            serde_json::from_str(&fs::read_to_string(entry.path()).unwrap()).unwrap();
        let ref_file = task_val["ref_filename"].as_str().unwrap();
        let ref_val: Value =
            serde_json::from_str(&fs::read_to_string(refs_dir.join(ref_file)).unwrap()).unwrap();
        let ref_res: SessionTraceResult = serde_json::from_value(ref_val).unwrap();

        let sim = Arc::new(SimEnv::new(42 + idx as u64));
        let mut engine = Fix44SessionEngine::from_task_json(&task_val, sim).unwrap();
        let events = task_val["inbound_event_trace"].as_array().unwrap();
        let cand_res = engine.run_trace(events);

        let grade = grade_trace_result(&task_val, &cand_res, &ref_res);
        assert!(
            grade.exact_pass,
            "Task {} failed exact_pass: {:?}",
            task_val["task_id"], grade
        );
        assert_eq!(grade.rlvr_reward, 1.0);
        assert!(grade.invariant_violations.is_empty());
    }
}

#[test]
fn test_week3_procedural_chaos_250_seeds_zero_violations() {
    for seed in 1000..1250 {
        let (task_spec, ref_res) =
            generate_chaos_scenario_rust(seed).expect("Chaos generation must succeed");
        let sim = Arc::new(SimEnv::new(seed));
        let mut engine = Fix44SessionEngine::from_task_json(&task_spec, sim).unwrap();
        let events = task_spec["inbound_event_trace"].as_array().unwrap();
        let cand_res = engine.run_trace(events);

        let grade = grade_trace_result(&task_spec, &cand_res, &ref_res);
        assert!(grade.exact_pass);
        assert_eq!(grade.rlvr_reward, 1.0);
        assert!(grade.invariant_violations.is_empty());
    }
}

#[tokio::test]
async fn test_week4_live_tcp_loopback_chaos_socket_session() {
    let summary = run_tcp_loopback_chaos_session(7777)
        .await
        .expect("TCP loopback chaos session must succeed");
    assert_eq!(summary.tcp_chunks_transmitted, 3);
    assert_eq!(summary.valid_frames_decoded, 2);
    assert_eq!(summary.garbled_frames_dropped, 1);
    assert!(summary.outbound_responses_emitted >= 2);
    assert!(summary.invariant_violations.is_empty());
}

#[test]
fn test_week4_rlvr_continuous_reward_rejects_broken_mutations() {
    let (task_spec, ref_res) = generate_chaos_scenario_rust(2026).unwrap();

    // Mutate candidate output: resend an Admin Heartbeat (35=0) with PossDupFlag=Y (violates Invariant I4)
    let mut mutated = ref_res.clone();
    if let Some(first) = mutated.outbound_messages.first_mut() {
        first.msg_type = "0".to_string();
        first.poss_dup_flag = true;
    }

    let grade = grade_trace_result(&task_spec, &mutated, &ref_res);
    assert!(!grade.exact_pass);
    assert!(grade.rlvr_reward < 0.6);
    assert!(!grade.invariant_violations.is_empty());
}
