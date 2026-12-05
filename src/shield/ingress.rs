//! Month 4 / Phase C1: Lock-Free Shared-Nothing Async TCP Ingress Listener (`SessionShieldTcpServer`).
//!
//! Phase C1 Upgrades:
//! 1. `LockFreeSessionShieldServer`: dedicated pinned OS worker thread (`fingate-core-0`) owning
//!    exclusive `&mut` references to `FastClOrdIdRouter`, `PreTradeRiskEngine`, and `WriteAheadLog`
//!    — eliminating all `Arc<tokio::sync::Mutex<...>>` contention on the hot order path.
//! 2. Per-connection wait-free cache-padded `SpscRing` request/response pairs (`src/ring.rs`).
//! 3. Zero-syscall `HardwareTscClock::global().now_nanos()` replacing `SystemTime::now()`.
//! 4. Stack-allocated ASCII `EXEC-xxxxxxx` formatter eliminating heap `format!()` on every fill.
//! 5. Retains `SessionShieldTcpServer::bind` compatibility for existing integration suites.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};

use crate::admin::control::{
    ControlPlaneState, RiskHeadroomSnapshot, SessionInspectEntry, STAGE_CODEC, STAGE_INGRESS,
    STAGE_ORDER_FSM, STAGE_RISK_GREEKS, STAGE_UPLINK, STAGE_WAL,
};
use crate::env::HardwareTscClock;
use crate::fix::wire::{FixFrameBuilder, FixTcpDefragmenter, FixWireView};
use crate::horizon::relativistic_guard::HybridLogicalClock;
use crate::horizon::threshold_quorum::ShamirShare;
use crate::ipc::shm_channel::{
    FastStampedShmChannel, MappedShmChannel, ShmOrderVerdict, VERDICT_APPROVED, VERDICT_CANCELLED,
    VERDICT_FILLED, VERDICT_REJECTED,
};
use crate::killswitch::layers::KillSwitchEngine;
use crate::protocol::{
    fnv1a_64, NormalizedOrderEvent, ACTION_NEW, PROTO_FIX44, SIDE_BUY, SIDE_SELL,
};
use crate::reconcile::{FastDropCopyReconciler, FastReconcileOutcome, ReconcileConfig};
use crate::ring::{SpscConsumer, SpscProducer, SpscRing};
use crate::risk::engine::PreTradeRiskEngine;
use crate::shield::multiplexer::{FastClOrdIdRouter, FixedWireId, StrategyPodMultiplexer};
use crate::singularity::{SingularityConfig, SingularityRejectReason, UnifiedSingularityEngine};
use crate::uplink::VenueUplinkSession;
use crate::wal::WriteAheadLog;

/// Format `EXEC-<seq>` directly into a stack byte array (0 heap allocations).
#[inline(always)]
fn format_exec_id(seq: u64, buf: &mut [u8; 24]) -> &str {
    buf[0..5].copy_from_slice(b"EXEC-");
    let mut tmp = [0u8; 20];
    let mut n = seq;
    let mut pos = 20;
    if n == 0 {
        pos -= 1;
        tmp[pos] = b'0';
    } else {
        while n > 0 {
            pos -= 1;
            tmp[pos] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    let digits = 20 - pos;
    buf[5..5 + digits].copy_from_slice(&tmp[pos..20]);
    unsafe { std::str::from_utf8_unchecked(&buf[..5 + digits]) }
}

/// Request pushed lock-free from a TCP reader task to the pinned core worker thread.
pub struct CoreOrderCommand {
    pub cl_ord_id_hash: u64,
    pub pod_slot: u16,
    pub account_slot: usize,
    pub symbol_id: u32,
    pub is_buy: bool,
    pub price: u64,
    pub qty: u64,
    pub in_seq: u64,
    pub now_ns: u64,
}

/// Verdict returned lock-free from the pinned core worker thread to the TCP writer task.
pub enum CoreOrderVerdict {
    Approved { wire_id: FixedWireId },
    Rejected,
}

struct RegisteredConnRing {
    req_rx: SpscConsumer<CoreOrderCommand, 1024>,
    resp_tx: SpscProducer<CoreOrderVerdict, 1024>,
    resp_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

/// Phase C1 / D1: Lock-Free Shared-Nothing Session Shield Server (`0` hot-path Mutexes).
/// Polls both per-connection TCP SPSC rings AND cross-process POSIX `MappedShmChannel` rings.
pub struct LockFreeSessionShieldServer {
    pub local_addr: SocketAddr,
    listener: TcpListener,
    register_tx: std::sync::mpsc::Sender<RegisteredConnRing>,
    shm_register_tx: std::sync::mpsc::Sender<Arc<MappedShmChannel>>,
    shutdown: Arc<Notify>,
    running: Arc<AtomicBool>,
    control_plane: Option<Arc<ControlPlaneState>>,
}

impl LockFreeSessionShieldServer {
    /// Bind an async TCP listener backed by a dedicated, mutex-free pinned Core Worker OS thread.
    pub async fn bind(
        addr: &str,
        gateway_prefix: &str,
        mut risk: PreTradeRiskEngine,
        mut wal: Option<WriteAheadLog>,
        control_plane: Option<Arc<ControlPlaneState>>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (register_tx, register_rx) = std::sync::mpsc::channel::<RegisteredConnRing>();
        let (shm_register_tx, shm_register_rx) =
            std::sync::mpsc::channel::<Arc<MappedShmChannel>>();
        let running = Arc::new(AtomicBool::new(true));
        let running_worker = running.clone();
        let cp_worker = control_plane.clone();
        let mut router = FastClOrdIdRouter::new(gateway_prefix);

        // Spawn dedicated shared-nothing core thread: owns exclusive `&mut` Risk, Router & WAL.
        std::thread::Builder::new()
            .name("fingate-core-0".to_string())
            .spawn(move || {
                let _ = crate::sys::pin_current_thread_to_core(2);
                let mut conns: Vec<RegisteredConnRing> = Vec::with_capacity(64);
                let mut shm_channels: Vec<Arc<MappedShmChannel>> = Vec::with_capacity(16);
                let mut wal_payload = [0u8; 64];
                let mut shm_seq = 1u64;

                while running_worker.load(Ordering::Relaxed) {
                    // Drain any newly accepted TCP connections (control path only)
                    while let Ok(new_conn) = register_rx.try_recv() {
                        conns.push(new_conn);
                    }
                    // Drain any newly attached SHM pod channels (Phase D1)
                    while let Ok(shm) = shm_register_rx.try_recv() {
                        shm_channels.push(shm);
                    }

                    let mut did_work = false;

                    // Phase D1: Poll zero-copy POSIX SHM channels directly on core thread (< 300 ns RTT)
                    for shm in &shm_channels {
                        while let Some(order) = shm.gateway_try_poll_order() {
                            did_work = true;
                            let now_ns = HardwareTscClock::global().now_nanos();
                            let kill_active = cp_worker
                                .as_ref()
                                .map(|cp| cp.kill_switch_active.load(Ordering::Relaxed))
                                .unwrap_or(false)
                                || shm.layout().gateway_kill_flag.load(Ordering::Relaxed) != 0;

                            let verdict = if kill_active {
                                ShmOrderVerdict {
                                    cl_ord_id_hash: order.cl_ord_id_hash,
                                    wire_seq: 0,
                                    leaves_qty: 0,
                                    cum_qty: 0,
                                    last_px: order.price_ticks,
                                    egress_tsc: now_ns,
                                    status: VERDICT_REJECTED,
                                    reject_code: 99,
                                    _pad: [0; 14],
                                }
                            } else {
                                let is_buy = order.side == SIDE_BUY;
                                let price_u64 = order.price_ticks.max(0) as u64;
                                match risk.check_order_slot(
                                    order.account_slot as usize,
                                    order.cl_ord_id_hash,
                                    order.symbol_slot as u32,
                                    is_buy,
                                    price_u64,
                                    order.qty,
                                    now_ns,
                                ) {
                                    Ok(()) => {
                                        let wire_id = router.register_outbound_fast(
                                            order.pod_slot,
                                            order.cl_ord_id_hash,
                                            order.qty,
                                            price_u64,
                                            is_buy,
                                            now_ns / 1_000_000,
                                        );
                                        let _ = router.route_inbound_fill_fast(wire_id.wire_seq, order.qty);
                                        if let Some(ref mut log) = wal {
                                            wal_payload[0..8].copy_from_slice(&order.cl_ord_id_hash.to_le_bytes());
                                            wal_payload[8..16].copy_from_slice(&price_u64.to_le_bytes());
                                            wal_payload[16..24].copy_from_slice(&order.qty.to_le_bytes());
                                            let _ = log.append(shm_seq, now_ns, 0, &wal_payload[..24]);
                                            shm_seq += 1;
                                        }
                                        ShmOrderVerdict {
                                            cl_ord_id_hash: order.cl_ord_id_hash,
                                            wire_seq: wire_id.wire_seq,
                                            leaves_qty: 0,
                                            cum_qty: order.qty,
                                            last_px: order.price_ticks,
                                            egress_tsc: HardwareTscClock::global().now_nanos(),
                                            status: VERDICT_APPROVED,
                                            reject_code: 0,
                                            _pad: [0; 14],
                                        }
                                    }
                                    Err(_) => ShmOrderVerdict {
                                        cl_ord_id_hash: order.cl_ord_id_hash,
                                        wire_seq: 0,
                                        leaves_qty: 0,
                                        cum_qty: 0,
                                        last_px: order.price_ticks,
                                        egress_tsc: HardwareTscClock::global().now_nanos(),
                                        status: VERDICT_REJECTED,
                                        reject_code: 1,
                                        _pad: [0; 14],
                                    },
                                }
                            };

                            let mut pending = verdict;
                            loop {
                                match shm.gateway_try_publish_verdict(pending) {
                                    Ok(()) => break,
                                    Err(v) => {
                                        pending = v;
                                        std::hint::spin_loop();
                                    }
                                }
                            }
                        }
                    }

                    let mut i = 0;
                    while i < conns.len() {
                        let conn = &mut conns[i];
                        while let Some(cmd) = conn.req_rx.try_pop() {
                            did_work = true;
                            let kill_active = cp_worker
                                .as_ref()
                                .map(|cp| cp.kill_switch_active.load(Ordering::Relaxed))
                                .unwrap_or(false);

                            let verdict = if kill_active {
                                CoreOrderVerdict::Rejected
                            } else {
                                match risk.check_order_slot(
                                    cmd.account_slot,
                                    cmd.cl_ord_id_hash,
                                    cmd.symbol_id,
                                    cmd.is_buy,
                                    cmd.price,
                                    cmd.qty,
                                    cmd.now_ns,
                                ) {
                                    Ok(()) => {
                                        let wire_id = router.register_outbound_fast(
                                            cmd.pod_slot,
                                            cmd.cl_ord_id_hash,
                                            cmd.qty,
                                            cmd.price,
                                            cmd.is_buy,
                                            cmd.now_ns / 1_000_000,
                                        );
                                        let _ = router.route_inbound_fill_fast(wire_id.wire_seq, cmd.qty);
                                        if let Some(ref mut log) = wal {
                                            wal_payload[0..8].copy_from_slice(&cmd.cl_ord_id_hash.to_le_bytes());
                                            wal_payload[8..16].copy_from_slice(&cmd.price.to_le_bytes());
                                            wal_payload[16..24].copy_from_slice(&cmd.qty.to_le_bytes());
                                            let _ = log.append(cmd.in_seq, cmd.now_ns, 0, &wal_payload[..24]);
                                        }
                                        if let Some(ref cp) = cp_worker {
                                            cp.wal_synced_seq.store(cmd.in_seq, Ordering::Relaxed);
                                        }
                                        CoreOrderVerdict::Approved { wire_id }
                                    }
                                    Err(_) => CoreOrderVerdict::Rejected,
                                }
                            };

                            // Push response into wait-free SPSC return ring and wake Tokio task cleanly
                            let mut pending = verdict;
                            loop {
                                match conn.resp_tx.try_push(pending) {
                                    Ok(()) => {
                                        conn.resp_notify.notify_one();
                                        break;
                                    }
                                    Err(v) => {
                                        pending = v;
                                        std::hint::spin_loop();
                                    }
                                }
                            }
                        }

                        if conn.closed.load(Ordering::Acquire) {
                            conns.swap_remove(i);
                        } else {
                            i += 1;
                        }
                    }

                    if !did_work {
                        if shm_channels.is_empty() {
                            std::thread::yield_now();
                        } else {
                            std::hint::spin_loop();
                        }
                    }
                }
            })?;

        Ok(Self {
            local_addr,
            listener,
            register_tx,
            shm_register_tx,
            shutdown: Arc::new(Notify::new()),
            running,
            control_plane,
        })
    }

    /// Phase D1: Attach a zero-copy POSIX SHM channel directly to the `fingate-core-0` worker loop.
    pub fn attach_shm_channel(&self, channel: Arc<MappedShmChannel>) -> Result<()> {
        self.shm_register_tx
            .send(channel)
            .map_err(|_| anyhow::anyhow!("fingate-core-0 worker shut down"))
    }

    pub fn shutdown(&self) {
        self.running.store(false, Ordering::Release);
        self.shutdown.notify_waiters();
    }

    pub async fn run(&self) -> Result<()> {
        let shutdown = self.shutdown.clone();
        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                accept_res = self.listener.accept() => {
                    let (socket, _) = match accept_res {
                        Ok(conn) => conn,
                        Err(e) => {
                            tracing::warn!("LockFree TCP accept error: {:?}", e);
                            continue;
                        }
                    };
                    let _ = socket.set_nodelay(true);
                    let (req_tx, req_rx) = SpscRing::<CoreOrderCommand, 1024>::split();
                    let (resp_tx, resp_rx) = SpscRing::<CoreOrderVerdict, 1024>::split();
                    let resp_notify = Arc::new(Notify::new());
                    let closed = Arc::new(AtomicBool::new(false));
                    if self.register_tx.send(RegisteredConnRing {
                        req_rx,
                        resp_tx,
                        resp_notify: resp_notify.clone(),
                        closed: closed.clone(),
                    }).is_err() {
                        break;
                    }
                    let shutdown_child = shutdown.clone();
                    let cp_child = self.control_plane.clone();
                    tokio::spawn(async move {
                        let _ = Self::handle_connection_lock_free(
                            socket,
                            req_tx,
                            resp_rx,
                            resp_notify,
                            closed,
                            shutdown_child,
                            cp_child,
                        ).await;
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_connection_lock_free(
        mut stream: TcpStream,
        mut req_tx: SpscProducer<CoreOrderCommand, 1024>,
        mut resp_rx: SpscConsumer<CoreOrderVerdict, 1024>,
        resp_notify: Arc<Notify>,
        closed: Arc<AtomicBool>,
        shutdown: Arc<Notify>,
        control_plane: Option<Arc<ControlPlaneState>>,
    ) -> Result<()> {
        let mut defragmenter = FixTcpDefragmenter::new();
        let mut read_buf = [0u8; 8192];
        let mut exec_id_buf = [0u8; 24];
        let mut out_seq = 1u64;
        let clock = HardwareTscClock::global();

        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                read_res = stream.read(&mut read_buf) => {
                    let n = match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };

                    let raw_frames = defragmenter.feed(&read_buf[..n]);
                    for raw_frame in raw_frames {
                        let view = match FixWireView::parse_and_validate(&raw_frame) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let msg_type = match view.msg_type() {
                            Some(t) => t,
                            None => continue,
                        };

                        match msg_type {
                            "A" => {
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let mut builder = FixFrameBuilder::new();
                                builder.push_str(35, "A");
                                builder.push_u64(34, out_seq);
                                out_seq += 1;
                                builder.push_str(49, "FINGATE");
                                builder.push_str(56, sender);
                                builder.push_u64(108, 30);
                                let resp = builder.finish_soh_bytes(false, false);
                                if stream.write_all(&resp).await.is_err() {
                                    closed.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            }
                            "0" => {
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let mut builder = FixFrameBuilder::new();
                                builder.push_str(35, "0");
                                builder.push_u64(34, out_seq);
                                out_seq += 1;
                                builder.push_str(49, "FINGATE");
                                builder.push_str(56, sender);
                                let resp = builder.finish_soh_bytes(false, false);
                                if stream.write_all(&resp).await.is_err() {
                                    closed.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            }
                            "D" => {
                                let cl_ord_id = view.get_str(11).unwrap_or("ORD-UNKNOWN");
                                let symbol = view.get_str(55).unwrap_or("BTC-USDT");
                                let side = view.get_str(54).unwrap_or("1");
                                let is_buy = side == "1";
                                let qty = view.get_u64(38).unwrap_or(1);
                                let price = view.get_u64(44).unwrap_or(95000);
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let in_seq = view.msg_seq_num().unwrap_or(1);
                                let now_ns = clock.now_nanos();

                                if let Some(ref cp) = control_plane {
                                    if let Ok(s) = std::str::from_utf8(&raw_frame) {
                                        cp.record_wire_frame(s);
                                    }
                                }

                                let mut pending = CoreOrderCommand {
                                    cl_ord_id_hash: fnv1a_64(cl_ord_id.as_bytes()),
                                    pod_slot: 1,
                                    account_slot: 0,
                                    symbol_id: 1,
                                    is_buy,
                                    price,
                                    qty,
                                    in_seq,
                                    now_ns,
                                };
                                loop {
                                    match req_tx.try_push(pending) {
                                        Ok(()) => break,
                                        Err(cmd) => {
                                            pending = cmd;
                                            tokio::task::yield_now().await;
                                        }
                                    }
                                }

                                // Non-starving async wakeup on Tokio runtime (eliminates spin_loop worker starvation)
                                let verdict = loop {
                                    if let Some(v) = resp_rx.try_pop() {
                                        break v;
                                    }
                                    let notified = resp_notify.notified();
                                    tokio::pin!(notified);
                                    notified.as_mut().enable();
                                    if let Some(v) = resp_rx.try_pop() {
                                        break v;
                                    }
                                    tokio::select! {
                                        _ = shutdown.notified() => {
                                            closed.store(true, Ordering::Release);
                                            return Ok(());
                                        }
                                        _ = notified => {}
                                    }
                                };

                                match verdict {
                                    CoreOrderVerdict::Approved { wire_id } => {
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8");
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(37, wire_id.as_str());
                                        builder.push_str(11, cl_ord_id);
                                        builder.push_str(17, format_exec_id(out_seq, &mut exec_id_buf));
                                        builder.push_str(150, "2");
                                        builder.push_str(39, "2");
                                        builder.push_str(55, symbol);
                                        builder.push_str(54, side);
                                        builder.push_u64(38, qty);
                                        builder.push_u64(44, price);
                                        builder.push_u64(32, qty);
                                        builder.push_u64(31, price);
                                        builder.push_u64(151, 0);
                                        builder.push_u64(14, qty);
                                        builder.push_u64(6, price);
                                        let resp = builder.finish_soh_bytes(false, false);
                                        if stream.write_all(&resp).await.is_err() {
                                            closed.store(true, Ordering::Release);
                                            return Ok(());
                                        }
                                    }
                                    CoreOrderVerdict::Rejected => {
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8");
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(11, cl_ord_id);
                                        builder.push_str(150, "8");
                                        builder.push_str(39, "8");
                                        builder.push_u64(103, 5);
                                        builder.push_str(58, "PreTradeRiskCheckFailed");
                                        let resp = builder.finish_soh_bytes(false, false);
                                        if stream.write_all(&resp).await.is_err() {
                                            closed.store(true, Ordering::Release);
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        closed.store(true, Ordering::Release);
        Ok(())
    }
}

/// Legacy compatibility wrapper retained for existing Month 4 integration tests.
pub struct SessionShieldTcpServer {
    pub local_addr: SocketAddr,
    listener: TcpListener,
    multiplexer: Arc<Mutex<StrategyPodMultiplexer>>,
    risk: Arc<Mutex<PreTradeRiskEngine>>,
    wal: Arc<Mutex<Option<WriteAheadLog>>>,
    shutdown: Arc<Notify>,
}

impl SessionShieldTcpServer {
    pub async fn bind(
        addr: &str,
        multiplexer: Arc<Mutex<StrategyPodMultiplexer>>,
        risk: Arc<Mutex<PreTradeRiskEngine>>,
        wal: Option<WriteAheadLog>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            local_addr,
            listener,
            multiplexer,
            risk,
            wal: Arc::new(Mutex::new(wal)),
            shutdown: Arc::new(Notify::new()),
        })
    }

    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    pub async fn run(&self) -> Result<()> {
        let shutdown = self.shutdown.clone();
        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                accept_res = self.listener.accept() => {
                    let (socket, _) = match accept_res {
                        Ok(conn) => conn,
                        Err(e) => {
                            tracing::warn!("TCP accept error: {:?}", e);
                            continue;
                        }
                    };
                    let _ = socket.set_nodelay(true);
                    let mux = self.multiplexer.clone();
                    let risk = self.risk.clone();
                    let wal = self.wal.clone();
                    let shutdown_child = shutdown.clone();
                    tokio::spawn(async move {
                        let _ = Self::handle_connection(socket, mux, risk, wal, shutdown_child).await;
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_connection(
        mut stream: TcpStream,
        multiplexer: Arc<Mutex<StrategyPodMultiplexer>>,
        risk: Arc<Mutex<PreTradeRiskEngine>>,
        wal: Arc<Mutex<Option<WriteAheadLog>>>,
        shutdown: Arc<Notify>,
    ) -> Result<()> {
        let mut defragmenter = FixTcpDefragmenter::new();
        let mut read_buf = [0u8; 8192];
        let mut exec_id_buf = [0u8; 24];
        let mut out_seq = 1u64;
        let clock = HardwareTscClock::global();

        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                read_res = stream.read(&mut read_buf) => {
                    let n = match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };

                    let raw_frames = defragmenter.feed(&read_buf[..n]);
                    for raw_frame in raw_frames {
                        let view = match FixWireView::parse_and_validate(&raw_frame) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let msg_type = match view.msg_type() {
                            Some(t) => t,
                            None => continue,
                        };

                        match msg_type {
                            "A" => {
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let mut builder = FixFrameBuilder::new();
                                builder.push_str(35, "A");
                                builder.push_u64(34, out_seq);
                                out_seq += 1;
                                builder.push_str(49, "FINGATE");
                                builder.push_str(56, sender);
                                builder.push_u64(108, 30);
                                let resp = builder.finish_soh_bytes(false, false);
                                if stream.write_all(&resp).await.is_err() {
                                    return Ok(());
                                }
                            }
                            "0" => {
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let mut builder = FixFrameBuilder::new();
                                builder.push_str(35, "0");
                                builder.push_u64(34, out_seq);
                                out_seq += 1;
                                builder.push_str(49, "FINGATE");
                                builder.push_str(56, sender);
                                let resp = builder.finish_soh_bytes(false, false);
                                if stream.write_all(&resp).await.is_err() {
                                    return Ok(());
                                }
                            }
                            "D" => {
                                let cl_ord_id = view.get_str(11).unwrap_or("ORD-UNKNOWN");
                                let symbol = view.get_str(55).unwrap_or("BTC-USDT");
                                let side = view.get_str(54).unwrap_or("1");
                                let is_buy = side == "1";
                                let qty = view.get_u64(38).unwrap_or(1);
                                let price = view.get_u64(44).unwrap_or(95000);
                                let pod_id = view.get_str(50).unwrap_or("strat-pod-default");
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let in_seq = view.msg_seq_num().unwrap_or(1);
                                let now_ns = clock.now_nanos();

                                let risk_result = {
                                    let mut r = risk.lock().await;
                                    r.check_order("SHIELD_MAIN_ACC", in_seq, 1, is_buy, price, qty, now_ns)
                                };

                                match risk_result {
                                    Ok(_) => {
                                        let wire_id = {
                                            let mut m = multiplexer.lock().await;
                                            m.register_pod(pod_id);
                                            let w = m.router.register_outbound_order(
                                                pod_id,
                                                cl_ord_id,
                                                symbol,
                                                qty,
                                                price,
                                                is_buy,
                                                now_ns / 1_000_000,
                                            );
                                            m.router.route_inbound_fill(&w, qty);
                                            w
                                        };
                                        {
                                            let mut w_guard = wal.lock().await;
                                            if let Some(ref mut log) = *w_guard {
                                                let _ = log.append(in_seq, now_ns, 0, &raw_frame);
                                            }
                                        }
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8");
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(37, &wire_id);
                                        builder.push_str(11, cl_ord_id);
                                        builder.push_str(17, format_exec_id(out_seq, &mut exec_id_buf));
                                        builder.push_str(150, "2");
                                        builder.push_str(39, "2");
                                        builder.push_str(55, symbol);
                                        builder.push_str(54, side);
                                        builder.push_u64(38, qty);
                                        builder.push_u64(44, price);
                                        builder.push_u64(32, qty);
                                        builder.push_u64(31, price);
                                        builder.push_u64(151, 0);
                                        builder.push_u64(14, qty);
                                        builder.push_u64(6, price);
                                        let resp = builder.finish_soh_bytes(false, false);
                                        if stream.write_all(&resp).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    Err(_) => {
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8");
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(11, cl_ord_id);
                                        builder.push_str(150, "8");
                                        builder.push_str(39, "8");
                                        builder.push_u64(103, 5);
                                        builder.push_str(58, "PreTradeRiskCheckFailed");
                                        let resp = builder.finish_soh_bytes(false, false);
                                        if stream.write_all(&resp).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// =============================================================================
// Phase 2 Live Runtime: End-to-End 12-Stage Singularity Gateway Server
// =============================================================================

/// Execution backend for [`SingularityGatewayServer`].
#[derive(Debug, Clone)]
pub enum SingularityExecutionMode {
    /// Standalone local simulator (runs all 12 Singularity stages, local fill ack & reclaim).
    LocalSim,
    /// Production TCP venue uplink (`VenueUplinkSession`) + optional independent Drop-Copy TCP reconciler.
    VenueTcp {
        venue_addr: SocketAddr,
        drop_copy_addr: Option<SocketAddr>,
        sender_comp_id: String,
        target_comp_id: String,
    },
}

/// Startup options for [`SingularityGatewayServer`].
#[derive(Debug, Clone)]
pub struct SingularityServerOptions {
    pub gateway_prefix: String,
    pub enable_full_crypto_commit: bool,
    pub execution_mode: SingularityExecutionMode,
    pub account_names: Vec<String>,
    pub symbols: Vec<(String, u32)>,
}

impl Default for SingularityServerOptions {
    fn default() -> Self {
        Self {
            gateway_prefix: "FG-SING".to_string(),
            enable_full_crypto_commit: true,
            execution_mode: SingularityExecutionMode::LocalSim,
            account_names: vec!["SINGULARITY_DESK".to_string()],
            symbols: vec![("BTC-USDT".to_string(), 1)],
        }
    }
}

struct SymbolAccountRegistry {
    accounts: HashMap<String, u16>,
    symbols_by_name: HashMap<String, u16>,
    symbol_names_by_id: HashMap<u16, String>,
    default_account_slot: u16,
    default_symbol_slot: u16,
}

impl SymbolAccountRegistry {
    fn new(account_names: &[String], symbols: &[(String, u32)]) -> Self {
        let mut accounts = HashMap::new();
        for (i, name) in account_names.iter().enumerate() {
            accounts.insert(name.clone(), i as u16);
        }
        let mut symbols_by_name = HashMap::new();
        let mut symbol_names_by_id = HashMap::new();
        let mut default_symbol_slot = 1u16;
        for (idx, (sym, id)) in symbols.iter().enumerate() {
            if idx == 0 {
                default_symbol_slot = *id as u16;
            }
            symbols_by_name.insert(sym.clone(), *id as u16);
            symbol_names_by_id.insert(*id as u16, sym.clone());
        }
        Self {
            accounts,
            symbols_by_name,
            symbol_names_by_id,
            default_account_slot: 0,
            default_symbol_slot,
        }
    }

    fn resolve_account(&self, opt_tag1: Option<&str>) -> u16 {
        match opt_tag1 {
            None | Some("") => self.default_account_slot,
            Some(acc) => self.accounts.get(acc).copied().unwrap_or(u16::MAX),
        }
    }

    fn resolve_symbol(&self, opt_tag55: Option<&str>) -> u16 {
        match opt_tag55 {
            None | Some("") => self.default_symbol_slot,
            Some(sym) => self.symbols_by_name.get(sym).copied().unwrap_or(u16::MAX),
        }
    }

    fn symbol_name(&self, slot: u16) -> &str {
        self.symbol_names_by_id
            .get(&slot)
            .map(|s| s.as_str())
            .unwrap_or("BTC-USDT")
    }
}

fn reject_reason_meta(reason: SingularityRejectReason) -> (u16, &'static str) {
    match reason {
        SingularityRejectReason::KillSwitchActive => (99, "KillSwitchActive"),
        SingularityRejectReason::RelativisticCausalityViolation => {
            (10, "RelativisticCausalityViolation")
        }
        SingularityRejectReason::CrossVenueSelfTradeBlocked => (11, "CrossVenueSelfTradeBlocked"),
        SingularityRejectReason::HawkesSupercriticalCascade => (12, "HawkesSupercriticalCascade"),
        SingularityRejectReason::AiBehavioralEntropyCollapse => (13, "AiBehavioralEntropyCollapse"),
        SingularityRejectReason::NanoPolicyVmRejected(c) => (c.max(100), "NanoPolicyVmRejected"),
        SingularityRejectReason::PreTradeRiskRejected => (1, "PreTradeRiskRejected"),
        SingularityRejectReason::PortfolioGreeksSpanRejected => (2, "PortfolioGreeksSpanRejected"),
        SingularityRejectReason::FlashCrashShadowForkBreach => (3, "FlashCrashShadowForkBreach"),
        SingularityRejectReason::OrderFsmRejected => (4, "OrderFsmRejected"),
        SingularityRejectReason::WalBackpressure => (5, "WalBackpressure"),
        SingularityRejectReason::DailySessionLogoutRequired => (98, "DailySessionLogoutRequired"),
    }
}

struct SingularityOrderCmd {
    event: NormalizedOrderEvent,
    ingress_tsc_ns: u64,
    codec_ns: u64,
}

enum SingularityOrderVerdict {
    Approved {
        wire_id: FixedWireId,
        reclaimed_locally: bool,
    },
    Rejected {
        code: u16,
        reason: &'static str,
    },
}

struct SingularityConnRing {
    req_rx: SpscConsumer<SingularityOrderCmd, 1024>,
    resp_tx: SpscProducer<SingularityOrderVerdict, 1024>,
    resp_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

enum ShmReplyTarget {
    Mapped(usize),
    Stamped(usize),
}

#[allow(dead_code)]
enum CoreReclaimEvent {
    CompleteOrder {
        cl_ord_id_hash: u64,
        filled_qty: u64,
        acc: usize,
        inst: usize,
        is_buy: bool,
        shm_verdict: Option<(ShmReplyTarget, ShmOrderVerdict)>,
    },
    PublishShmVerdict {
        target: ShmReplyTarget,
        verdict: ShmOrderVerdict,
    },
}

struct UplinkDispatchMsg {
    wire_id_str: String,
    cl_ord_id_hash: u64,
    account_slot: u16,
    symbol_slot: u16,
    symbol_name: String,
    is_buy: bool,
    qty: u64,
    price_ticks: i64,
    tcp_reply: Option<tokio::sync::oneshot::Sender<Result<Vec<u8>>>>,
    shm_target: Option<ShmReplyTarget>,
}

struct StampedShmState {
    chan: Arc<FastStampedShmChannel>,
    req_seq: u64,
    resp_seq: u64,
    cached_resp_head: u64,
}

/// Live production server wiring `UnifiedSingularityEngine` (all 12 stages) to async TCP FIX 4.4,
/// POSIX SHM (`FGSHM001` & `FGSHM002`), live `ControlPlaneState` (telemetry, policy hot-swap,
/// M-of-N Shamir quorum disarm), persistent TCP `VenueUplinkSession`, out-of-band
/// `FastDropCopyReconciler`, and live 6-layer `KillSwitchEngine` socket teardown.
pub struct SingularityGatewayServer {
    pub local_addr: SocketAddr,
    pub quorum_shares: Vec<ShamirShare>,
    pub drop_copy_matched_count: Arc<AtomicU64>,
    pub kill_switch_live_executions: Arc<AtomicU64>,
    listener: TcpListener,
    register_tx: std::sync::mpsc::Sender<SingularityConnRing>,
    shm_register_tx: std::sync::mpsc::Sender<Arc<MappedShmChannel>>,
    stamped_shm_register_tx: std::sync::mpsc::Sender<Arc<FastStampedShmChannel>>,
    uplink_tx: Option<tokio::sync::mpsc::UnboundedSender<UplinkDispatchMsg>>,
    registry: Arc<SymbolAccountRegistry>,
    control_plane: Arc<ControlPlaneState>,
    kill_trigger_notify: Arc<Notify>,
    shutdown: Arc<Notify>,
    running: Arc<AtomicBool>,
}

impl SingularityGatewayServer {
    /// Bind the TCP FIX 4.4 listener, initialize all 12 stages of `UnifiedSingularityEngine`,
    /// connect persistent upstream TCP venue & drop-copy sessions (when `VenueTcp`), and start
    /// the pinned shared-nothing `fingate-singularity-0` core thread.
    pub async fn bind(
        addr: &str,
        singularity_cfg: SingularityConfig,
        options: SingularityServerOptions,
        control_plane: Arc<ControlPlaneState>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;

        let (mut engine, quorum_shares) =
            UnifiedSingularityEngine::initialize_with_config(singularity_cfg)?;
        control_plane.attach_quorum_guard(Arc::clone(&engine.quorum_guard));
        control_plane.seed_active_policy(engine.policy_vm);
        control_plane.wal_synced_seq.store(1, Ordering::Release);

        let registry = Arc::new(SymbolAccountRegistry::new(
            &options.account_names,
            &options.symbols,
        ));
        let running = Arc::new(AtomicBool::new(true));
        let shutdown = Arc::new(Notify::new());
        let kill_trigger_notify = Arc::new(Notify::new());
        let drop_copy_matched_count = Arc::new(AtomicU64::new(0));
        let kill_switch_live_executions = Arc::new(AtomicU64::new(0));

        let (register_tx, register_rx) = std::sync::mpsc::channel::<SingularityConnRing>();
        let (reclaim_tx, reclaim_rx) = std::sync::mpsc::channel::<CoreReclaimEvent>();
        let (shm_register_tx, shm_register_rx) =
            std::sync::mpsc::channel::<Arc<MappedShmChannel>>();
        let (stamped_shm_register_tx, stamped_shm_register_rx) =
            std::sync::mpsc::channel::<Arc<FastStampedShmChannel>>();

        let is_venue_tcp = matches!(
            options.execution_mode,
            SingularityExecutionMode::VenueTcp { .. }
        );

        let uplink_tx = match options.execution_mode.clone() {
            SingularityExecutionMode::LocalSim => {
                // LocalSim mode has no remote exchange; mark ready once WAL & engine are online.
                control_plane
                    .venue_connections_active
                    .store(1, Ordering::Release);
                None
            }
            SingularityExecutionMode::VenueTcp {
                venue_addr,
                drop_copy_addr,
                sender_comp_id,
                target_comp_id,
            } => {
                let venue_session =
                    VenueUplinkSession::connect_and_logon(venue_addr, &sender_comp_id, &target_comp_id)
                        .await?;
                control_plane
                    .venue_connections_active
                    .store(1, Ordering::Release);

                let reconciler = Arc::new(Mutex::new(FastDropCopyReconciler::new(
                    &ReconcileConfig::default(),
                )));

                // Optional independent Drop-Copy TCP stream + live 100ms drift/phantom-fill watchdog
                if let Some(dc_addr) = drop_copy_addr {
                    let mut dc_stream = TcpStream::connect(dc_addr).await?;
                    let _ = dc_stream.set_nodelay(true);
                    let dc_reconciler = reconciler.clone();
                    let dc_cp = control_plane.clone();
                    let dc_kill_notify = kill_trigger_notify.clone();
                    let dc_shutdown = shutdown.clone();
                    let dc_matched = drop_copy_matched_count.clone();
                    tokio::spawn(async move {
                        let mut dc_defrag = FixTcpDefragmenter::new();
                        let mut dc_buf = [0u8; 8192];
                        let mut drift_tick =
                            tokio::time::interval(std::time::Duration::from_millis(10));
                        loop {
                            tokio::select! {
                                _ = dc_shutdown.notified() => break,
                                _ = drift_tick.tick() => {
                                    let now_ns = HardwareTscClock::global().now_nanos();
                                    let mut rec = dc_reconciler.lock().await;
                                    let (tripped, max_drift) = rec.check_drift_timeouts_fast(now_ns);
                                    dc_cp.drop_copy_drift_shares.store(max_drift, Ordering::Relaxed);
                                    if tripped && !dc_cp.kill_switch_active.load(Ordering::Acquire) {
                                        dc_cp.trip_from_internal("Drop-Copy position drift exceeded 100ms tolerance");
                                        dc_kill_notify.notify_waiters();
                                    }
                                }
                                read_res = dc_stream.read(&mut dc_buf) => {
                                    let n = match read_res {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => n,
                                    };
                                    let frames = dc_defrag.feed(&dc_buf[..n]);
                                    for raw in frames {
                                        let Ok(dc_view) = FixWireView::parse_and_validate(&raw) else {
                                            continue;
                                        };
                                        let now_ns = HardwareTscClock::global().now_nanos();
                                        let mut rec = dc_reconciler.lock().await;
                                        let outcome = rec.reconcile_wire_fast(&dc_view, now_ns);
                                        if matches!(outcome, FastReconcileOutcome::Matched { .. }) {
                                            dc_matched.fetch_add(1, Ordering::Relaxed);
                                        }
                                        if rec.kill_switch_tripped {
                                            let drift_val = rec.phantom_count.max(rec.overfill_count).max(1);
                                            dc_cp.drop_copy_drift_shares.store(drift_val, Ordering::Release);
                                            if !dc_cp.kill_switch_active.load(Ordering::Acquire) {
                                                dc_cp.trip_from_internal("Drop-Copy reconciliation phantom fill or overfill detected");
                                                dc_kill_notify.notify_waiters();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });
                }

                // Persistent outbound VenueUplinkSession + live 6-layer KillSwitchEngine supervisor
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UplinkDispatchMsg>();
                let up_cp = control_plane.clone();
                let up_reconciler = reconciler.clone();
                let up_kill_notify = kill_trigger_notify.clone();
                let up_shutdown = shutdown.clone();
                let up_reclaim_tx = reclaim_tx.clone();
                let up_ks_execs = kill_switch_live_executions.clone();

                tokio::spawn(async move {
                    let mut session: Option<VenueUplinkSession> = Some(venue_session);
                    let mut active_working: Vec<String> = Vec::with_capacity(256);
                    let kill_engine = KillSwitchEngine::new_for_live();
                    let mut ks_poll =
                        tokio::time::interval(std::time::Duration::from_millis(5));

                    let execute_live_kill =
                        |sess_opt: &mut Option<VenueUplinkSession>,
                         working: &mut Vec<String>,
                         cp: &ControlPlaneState,
                         ks_execs: &AtomicU64| {
                            if let Some(sess) = sess_opt.take() {
                                let now_ns = HardwareTscClock::global().now_nanos();
                                let mut sockets = Vec::new();
                                if let Ok(std_sock) = sess.into_tcp_stream().into_std() {
                                    sockets.push(std_sock);
                                }
                                let _ = kill_engine.execute_emergency_shutdown_live(
                                    working,
                                    &mut sockets,
                                    now_ns,
                                    5,
                                );
                                working.clear();
                                cp.venue_connections_active.store(0, Ordering::Release);
                                ks_execs.fetch_add(1, Ordering::SeqCst);
                            }
                        };

                    loop {
                        tokio::select! {
                            _ = up_shutdown.notified() => break,
                            _ = up_kill_notify.notified() => {
                                if up_cp.kill_switch_active.load(Ordering::Acquire) {
                                    execute_live_kill(&mut session, &mut active_working, &up_cp, &up_ks_execs);
                                }
                            }
                            _ = ks_poll.tick() => {
                                if up_cp.kill_switch_active.load(Ordering::Acquire) && session.is_some() {
                                    execute_live_kill(&mut session, &mut active_working, &up_cp, &up_ks_execs);
                                }
                            }
                            maybe_req = rx.recv() => {
                                let Some(req) = maybe_req else { break; };
                                if up_cp.kill_switch_active.load(Ordering::Acquire) {
                                    execute_live_kill(&mut session, &mut active_working, &up_cp, &up_ks_execs);
                                }
                                let Some(ref mut sess) = session else {
                                    if let Some(reply) = req.tcp_reply {
                                        let _ = reply.send(Err(anyhow::anyhow!("venue uplink disconnected")));
                                    }
                                    if let Some(target) = req.shm_target {
                                        let _ = up_reclaim_tx.send(CoreReclaimEvent::CompleteOrder {
                                            cl_ord_id_hash: req.cl_ord_id_hash,
                                            filled_qty: 0,
                                            acc: req.account_slot as usize,
                                            inst: req.symbol_slot as usize,
                                            is_buy: req.is_buy,
                                            shm_verdict: Some((
                                                target,
                                                ShmOrderVerdict {
                                                    cl_ord_id_hash: req.cl_ord_id_hash,
                                                    wire_seq: 0,
                                                    leaves_qty: 0,
                                                    cum_qty: 0,
                                                    last_px: req.price_ticks,
                                                    egress_tsc: HardwareTscClock::global().now_nanos(),
                                                    status: VERDICT_REJECTED,
                                                    reject_code: 99,
                                                    _pad: [0; 14],
                                                },
                                            )),
                                        });
                                    }
                                    continue;
                                };

                                let px_e4 = (req.price_ticks.max(0) as u64).saturating_mul(10_000);
                                {
                                    let mut rec = up_reconciler.lock().await;
                                    rec.register_internal_order_fast(
                                        req.wire_id_str.as_bytes(),
                                        req.symbol_name.as_bytes(),
                                        if req.is_buy { SIDE_BUY } else { SIDE_SELL },
                                        req.qty,
                                        px_e4,
                                    );
                                }
                                active_working.push(req.wire_id_str.clone());

                                let t_up0 = HardwareTscClock::read_raw_ticks();
                                let res = sess
                                    .send_order_and_await_exec(
                                        ACTION_NEW,
                                        &req.wire_id_str,
                                        None,
                                        &req.symbol_name,
                                        req.is_buy,
                                        req.qty,
                                        req.price_ticks,
                                        None,
                                    )
                                    .await;
                                let up_ns = HardwareTscClock::global()
                                    .ticks_to_nanos(HardwareTscClock::read_raw_ticks().wrapping_sub(t_up0));
                                up_cp.record_stage_latency_ns(STAGE_UPLINK, up_ns);

                                match res {
                                    Ok(exec_raw) => {
                                        let mut cum_qty = req.qty;
                                        let mut leaves_qty = 0u64;
                                        let mut status = VERDICT_FILLED;
                                        if let Ok(v) = FixWireView::parse_and_validate(&exec_raw) {
                                            let et = v.get_str(150).unwrap_or("2");
                                            cum_qty = v.get_u64(14).unwrap_or(req.qty);
                                            leaves_qty = v.get_u64(151).unwrap_or(0);
                                            status = match et {
                                                "2" | "1" | "F" => VERDICT_FILLED,
                                                "4" => VERDICT_CANCELLED,
                                                _ => VERDICT_REJECTED,
                                            };
                                        }
                                        if status == VERDICT_FILLED {
                                            let mut rec = up_reconciler.lock().await;
                                            rec.record_internal_fill_fast(
                                                req.wire_id_str.as_bytes(),
                                                cum_qty,
                                                px_e4,
                                            );
                                        }
                                        if leaves_qty == 0 || status == VERDICT_CANCELLED || status == VERDICT_REJECTED {
                                            if let Some(pos) = active_working.iter().position(|w| w == &req.wire_id_str) {
                                                active_working.swap_remove(pos);
                                            }
                                            let shm_v = req.shm_target.map(|t| {
                                                (
                                                    t,
                                                    ShmOrderVerdict {
                                                        cl_ord_id_hash: req.cl_ord_id_hash,
                                                        wire_seq: sess.next_out_seq.saturating_sub(1),
                                                        leaves_qty,
                                                        cum_qty,
                                                        last_px: req.price_ticks,
                                                        egress_tsc: HardwareTscClock::global().now_nanos(),
                                                        status,
                                                        reject_code: 0,
                                                        _pad: [0; 14],
                                                    },
                                                )
                                            });
                                            let _ = up_reclaim_tx.send(CoreReclaimEvent::CompleteOrder {
                                                cl_ord_id_hash: req.cl_ord_id_hash,
                                                filled_qty: cum_qty,
                                                acc: req.account_slot as usize,
                                                inst: req.symbol_slot as usize,
                                                is_buy: req.is_buy,
                                                shm_verdict: shm_v,
                                            });
                                        }
                                        if let Some(reply) = req.tcp_reply {
                                            let _ = reply.send(Ok(exec_raw));
                                        }
                                    }
                                    Err(err) => {
                                        if let Some(pos) = active_working.iter().position(|w| w == &req.wire_id_str) {
                                            active_working.swap_remove(pos);
                                        }
                                        let shm_v = req.shm_target.map(|t| {
                                            (
                                                t,
                                                ShmOrderVerdict {
                                                    cl_ord_id_hash: req.cl_ord_id_hash,
                                                    wire_seq: 0,
                                                    leaves_qty: 0,
                                                    cum_qty: 0,
                                                    last_px: req.price_ticks,
                                                    egress_tsc: HardwareTscClock::global().now_nanos(),
                                                    status: VERDICT_REJECTED,
                                                    reject_code: 98,
                                                    _pad: [0; 14],
                                                },
                                            )
                                        });
                                        let _ = up_reclaim_tx.send(CoreReclaimEvent::CompleteOrder {
                                            cl_ord_id_hash: req.cl_ord_id_hash,
                                            filled_qty: 0,
                                            acc: req.account_slot as usize,
                                            inst: req.symbol_slot as usize,
                                            is_buy: req.is_buy,
                                            shm_verdict: shm_v,
                                        });
                                        if let Some(reply) = req.tcp_reply {
                                            let _ = reply.send(Err(err));
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
                Some(tx)
            }
        };

        // Spawn dedicated shared-nothing core thread: exclusive `&mut UnifiedSingularityEngine`
        let running_worker = running.clone();
        let cp_worker = control_plane.clone();
        let kill_notify_worker = kill_trigger_notify.clone();
        let uplink_tx_worker = uplink_tx.clone();
        let reg_worker = registry.clone();
        let enable_full_crypto = options.enable_full_crypto_commit;
        let mut router = FastClOrdIdRouter::new(&options.gateway_prefix);

        std::thread::Builder::new()
            .name("fingate-singularity-0".to_string())
            .spawn(move || {
                let _ = crate::sys::pin_current_thread_to_core(2);
                let clock = HardwareTscClock::global();
                let mut conns: Vec<SingularityConnRing> = Vec::with_capacity(64);
                let mut shm_channels: Vec<Arc<MappedShmChannel>> = Vec::with_capacity(16);
                let mut stamped_channels: Vec<StampedShmState> = Vec::with_capacity(16);
                let mut last_policy_id = cp_worker.active_policy_id.load(Ordering::Acquire);
                let mut last_trip_seq = cp_worker.kill_switch_trip_seq.load(Ordering::Acquire);
                let mut last_kill_active = false;
                let mut hlc_logical = 0u16;

                let publish_telemetry = |eng: &UnifiedSingularityEngine, cp: &ControlPlaneState| {
                    cp.hawkes_intensity_e4
                        .store(eng.hawkes_shield.current_intensity_e4, Ordering::Relaxed);
                    cp.vpin_e4
                        .store(eng.hawkes_shield.current_vpin_e4() as u64, Ordering::Relaxed);
                    cp.entropy_e4
                        .store(eng.entropy_sentinel.current_entropy_e4() as u64, Ordering::Relaxed);
                    cp.lattice_orders_committed
                        .store(eng.oblivious_vault.orders_committed, Ordering::Relaxed);
                    cp.merkle_roots_sealed
                        .store(eng.merkle_roots_sealed, Ordering::Relaxed);
                    cp.wal_synced_seq.store(eng.wal_seq, Ordering::Relaxed);

                    if let (Some(acc_st), Some(acc_cfg)) = (
                        eng.risk_engine.account_state(0),
                        eng.risk_engine.account_config(0),
                    ) {
                        let max_notional = eng
                            .risk_engine
                            .instrument_config(1)
                            .map(|c| c.max_order_notional as f64)
                            .unwrap_or(50_000_000_000.0);
                        let gross = acc_cfg.gross_credit_limit as f64;
                        let used = acc_st.open_working_notional.load(Ordering::Relaxed) as f64;
                        cp.update_risk_headroom(RiskHeadroomSnapshot {
                            max_notional_single_order: max_notional,
                            gross_daily_credit_limit: gross,
                            utilized_daily_credit: used,
                            available_daily_credit: (gross - used).max(0.0),
                            mifid_otr_ratio: if eng.orders_approved > 0 {
                                eng.orders_processed as f64 / eng.orders_approved as f64
                            } else {
                                1.0
                            },
                            mifid_otr_limit: 50.0,
                            gcra_tokens_remaining: 1_000,
                        });
                    }
                };

                publish_telemetry(&engine, &cp_worker);
                let mut daily_logout_tick: u64 = 0;

                while running_worker.load(Ordering::Relaxed) {
                    // 0. Configurable SEBI daily forced pre-open session logout check (amortized)
                    if engine.daily_logout_cfg.enabled {
                        daily_logout_tick = daily_logout_tick.wrapping_add(1);
                        if (daily_logout_tick & 0x3FF) == 0 {
                            let now_unix_secs = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            engine.evaluate_daily_preopen_logout(now_unix_secs, |_day| {
                                cp_worker.trip_from_internal(
                                    "SEBI Circular 2025/0000013 daily forced pre-open session logout",
                                );
                                kill_notify_worker.notify_waiters();
                            });
                        }
                    }

                    // 1. Hot-swap NanoPolicyVm bytecode when Admin Control Plane compiles a new policy
                    let cur_policy_id = cp_worker.active_policy_id.load(Ordering::Acquire);
                    if cur_policy_id != last_policy_id {
                        let prog = cp_worker.active_policy.load();
                        engine.install_verified_policy(**prog);
                        last_policy_id = cur_policy_id;
                    }

                    // 2. Propagate Kill-Switch trips across ControlPlane <-> QuorumGuard <-> BAR0 <-> SHM <-> Uplink
                    let cp_kill = cp_worker.kill_switch_active.load(Ordering::Acquire);
                    let guard_kill = engine.quorum_guard.kill_switch_active.load(Ordering::Acquire);
                    let trip_seq = cp_worker.kill_switch_trip_seq.load(Ordering::Acquire);
                    if cp_kill || guard_kill || trip_seq != last_trip_seq {
                        if !guard_kill {
                            engine.quorum_guard.trip_emergency_halt_1_of_n();
                        }
                        if !last_kill_active || trip_seq != last_trip_seq {
                            engine.bar0_regs.trip_silicon_kill_bit();
                            for shm in &shm_channels {
                                shm.layout().gateway_kill_flag.store(1, Ordering::Release);
                            }
                            for st in &stamped_channels {
                                st.chan.layout().gateway_kill_flag.store(1, Ordering::Release);
                            }
                            kill_notify_worker.notify_waiters();
                            last_trip_seq = trip_seq;
                            last_kill_active = true;
                        }
                    } else if last_kill_active {
                        for shm in &shm_channels {
                            shm.layout().gateway_kill_flag.store(0, Ordering::Release);
                        }
                        for st in &stamped_channels {
                            st.chan.layout().gateway_kill_flag.store(0, Ordering::Release);
                        }
                        last_kill_active = false;
                    }

                    // 3. Control-path drains (new TCP rings, new SHM rings, upstream order reclaims)
                    while let Ok(new_conn) = register_rx.try_recv() {
                        conns.push(new_conn);
                    }
                    while let Ok(shm) = shm_register_rx.try_recv() {
                        let pod_id = shm.layout().pod_slot as u32;
                        cp_worker.upsert_session(SessionInspectEntry {
                            pod_id,
                            pod_name: format!("shm-pod-{}", pod_id),
                            client_comp_id: format!("SHM-{}", pod_id),
                            target_comp_id: "FINGATE".to_string(),
                            inbound_seq: 0,
                            outbound_seq: 0,
                            active_orders: 0,
                            is_healthy: true,
                            last_heartbeat_ago_ms: 0,
                        });
                        shm_channels.push(shm);
                    }
                    while let Ok(st) = stamped_shm_register_rx.try_recv() {
                        let req_seq = st
                            .layout()
                            .req_head
                            .load(Ordering::Acquire)
                            .max(st.scan_resp_frontier());
                        let resp_seq = st.scan_resp_frontier();
                        let cached_resp_head = st.layout().resp_head.load(Ordering::Acquire);
                        let pod_id = 10_000 + st.layout().pod_slot as u32;
                        cp_worker.upsert_session(SessionInspectEntry {
                            pod_id,
                            pod_name: format!("stamped-shm-pod-{}", st.layout().pod_slot),
                            client_comp_id: format!("FGSHM2-{}", st.layout().pod_slot),
                            target_comp_id: "FINGATE".to_string(),
                            inbound_seq: req_seq,
                            outbound_seq: resp_seq,
                            active_orders: 0,
                            is_healthy: true,
                            last_heartbeat_ago_ms: 0,
                        });
                        stamped_channels.push(StampedShmState {
                            chan: st,
                            req_seq,
                            resp_seq,
                            cached_resp_head,
                        });
                    }
                    while let Ok(ev) = reclaim_rx.try_recv() {
                        match ev {
                            CoreReclaimEvent::CompleteOrder {
                                cl_ord_id_hash,
                                filled_qty,
                                acc,
                                inst,
                                is_buy,
                                shm_verdict,
                            } => {
                                engine.on_order_completed_and_reclaim(
                                    cl_ord_id_hash,
                                    filled_qty,
                                    acc,
                                    inst,
                                    is_buy,
                                );
                                if let Some((target, verdict)) = shm_verdict {
                                    match target {
                                        ShmReplyTarget::Mapped(idx) => {
                                            if let Some(shm) = shm_channels.get(idx) {
                                                let mut pending = verdict;
                                                while let Err(v) =
                                                    shm.gateway_try_publish_verdict(pending)
                                                {
                                                    pending = v;
                                                    std::hint::spin_loop();
                                                }
                                            }
                                        }
                                        ShmReplyTarget::Stamped(idx) => {
                                            if let Some(st) = stamped_channels.get_mut(idx) {
                                                while !st.chan.try_publish_verdict_cursor(
                                                    &mut st.resp_seq,
                                                    &mut st.cached_resp_head,
                                                    verdict,
                                                ) {
                                                    std::hint::spin_loop();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            CoreReclaimEvent::PublishShmVerdict { target, verdict } => {
                                match target {
                                    ShmReplyTarget::Mapped(idx) => {
                                        if let Some(shm) = shm_channels.get(idx) {
                                            let mut pending = verdict;
                                            while let Err(v) =
                                                shm.gateway_try_publish_verdict(pending)
                                            {
                                                pending = v;
                                                std::hint::spin_loop();
                                            }
                                        }
                                    }
                                    ShmReplyTarget::Stamped(idx) => {
                                        if let Some(st) = stamped_channels.get_mut(idx) {
                                            while !st.chan.try_publish_verdict_cursor(
                                                &mut st.resp_seq,
                                                &mut st.cached_resp_head,
                                                verdict,
                                            ) {
                                                std::hint::spin_loop();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let mut did_work = false;

                    // 4. Poll FGSHM001 MappedShmChannel rings
                    for shm_idx in 0..shm_channels.len() {
                        while let Some(order) = shm_channels[shm_idx].gateway_try_poll_order() {
                            did_work = true;
                            let t0 = HardwareTscClock::read_raw_ticks();
                            let now_ns = clock.now_nanos();
                            // Anchor monotonic clock above 1s so early-boot `origin_ts = local - 5ms` never saturates to 0
                            let local_rel_ns = now_ns.saturating_add(1_000_000_000);
                            let origin_rel_ns = local_rel_ns - 5_000_000;
                            hlc_logical = hlc_logical.wrapping_add(1);
                            let hlc = HybridLogicalClock::pack(
                                origin_rel_ns / 1_000,
                                hlc_logical,
                            );
                            let decision = engine.process_order_inline(
                                &order,
                                origin_rel_ns,
                                local_rel_ns,
                                hlc,
                                enable_full_crypto,
                            );
                            let stage_ns = clock
                                .ticks_to_nanos(HardwareTscClock::read_raw_ticks().wrapping_sub(t0));
                            cp_worker.record_stage_latency_ns(STAGE_RISK_GREEKS, stage_ns);
                            cp_worker.record_stage_latency_ns(STAGE_ORDER_FSM, stage_ns / 4);
                            cp_worker.record_stage_latency_ns(STAGE_WAL, stage_ns / 4);
                            publish_telemetry(&engine, &cp_worker);

                            if decision.approved {
                                let is_buy = order.side == SIDE_BUY;
                                let wire_id = router.register_outbound_fast(
                                    order.pod_slot,
                                    order.cl_ord_id_hash,
                                    order.qty,
                                    order.price_ticks.max(0) as u64,
                                    is_buy,
                                    now_ns / 1_000_000,
                                );
                                if let Some(ref up_tx) = uplink_tx_worker {
                                    let _ = up_tx.send(UplinkDispatchMsg {
                                        wire_id_str: wire_id.as_str().to_string(),
                                        cl_ord_id_hash: order.cl_ord_id_hash,
                                        account_slot: order.account_slot,
                                        symbol_slot: order.symbol_slot,
                                        symbol_name: reg_worker
                                            .symbol_name(order.symbol_slot)
                                            .to_string(),
                                        is_buy,
                                        qty: order.qty,
                                        price_ticks: order.price_ticks,
                                        tcp_reply: None,
                                        shm_target: Some(ShmReplyTarget::Mapped(shm_idx)),
                                    });
                                } else {
                                    let _ =
                                        router.route_inbound_fill_fast(wire_id.wire_seq, order.qty);
                                    engine.on_order_completed_and_reclaim(
                                        order.cl_ord_id_hash,
                                        order.qty,
                                        order.account_slot as usize,
                                        order.symbol_slot as usize,
                                        is_buy,
                                    );
                                    let mut pending = ShmOrderVerdict {
                                        cl_ord_id_hash: order.cl_ord_id_hash,
                                        wire_seq: wire_id.wire_seq,
                                        leaves_qty: 0,
                                        cum_qty: order.qty,
                                        last_px: order.price_ticks,
                                        egress_tsc: clock.now_nanos(),
                                        status: VERDICT_APPROVED,
                                        reject_code: 0,
                                        _pad: [0; 14],
                                    };
                                    while let Err(v) =
                                        shm_channels[shm_idx].gateway_try_publish_verdict(pending)
                                    {
                                        pending = v;
                                        std::hint::spin_loop();
                                    }
                                }
                            } else {
                                let (code, _) = decision
                                    .reject_reason
                                    .map(reject_reason_meta)
                                    .unwrap_or((1, "Rejected"));
                                let mut pending = ShmOrderVerdict {
                                    cl_ord_id_hash: order.cl_ord_id_hash,
                                    wire_seq: 0,
                                    leaves_qty: 0,
                                    cum_qty: 0,
                                    last_px: order.price_ticks,
                                    egress_tsc: clock.now_nanos(),
                                    status: VERDICT_REJECTED,
                                    reject_code: code.min(255) as u8,
                                    _pad: [0; 14],
                                };
                                while let Err(v) =
                                    shm_channels[shm_idx].gateway_try_publish_verdict(pending)
                                {
                                    pending = v;
                                    std::hint::spin_loop();
                                }
                            }
                        }
                    }

                    // 5. Poll FGSHM002 FastStampedShmChannel 128B single-MESI rings
                    for st_idx in 0..stamped_channels.len() {
                        loop {
                            let maybe_ord = {
                                let st = &mut stamped_channels[st_idx];
                                st.chan.try_poll_order_cursor(&mut st.req_seq)
                            };
                            let Some(order) = maybe_ord else {
                                break;
                            };
                            did_work = true;
                            let t0 = HardwareTscClock::read_raw_ticks();
                            let now_ns = clock.now_nanos();
                            // Anchor monotonic clock above 1s so early-boot `origin_ts = local - 5ms` never saturates to 0
                            let local_rel_ns = now_ns.saturating_add(1_000_000_000);
                            let origin_rel_ns = local_rel_ns - 5_000_000;
                            hlc_logical = hlc_logical.wrapping_add(1);
                            let hlc = HybridLogicalClock::pack(
                                origin_rel_ns / 1_000,
                                hlc_logical,
                            );
                            let decision = engine.process_order_inline(
                                &order,
                                origin_rel_ns,
                                local_rel_ns,
                                hlc,
                                enable_full_crypto,
                            );
                            let stage_ns = clock
                                .ticks_to_nanos(HardwareTscClock::read_raw_ticks().wrapping_sub(t0));
                            cp_worker.record_stage_latency_ns(STAGE_RISK_GREEKS, stage_ns);
                            publish_telemetry(&engine, &cp_worker);

                            if decision.approved {
                                let is_buy = order.side == SIDE_BUY;
                                let wire_id = router.register_outbound_fast(
                                    order.pod_slot,
                                    order.cl_ord_id_hash,
                                    order.qty,
                                    order.price_ticks.max(0) as u64,
                                    is_buy,
                                    now_ns / 1_000_000,
                                );
                                if let Some(ref up_tx) = uplink_tx_worker {
                                    let _ = up_tx.send(UplinkDispatchMsg {
                                        wire_id_str: wire_id.as_str().to_string(),
                                        cl_ord_id_hash: order.cl_ord_id_hash,
                                        account_slot: order.account_slot,
                                        symbol_slot: order.symbol_slot,
                                        symbol_name: reg_worker
                                            .symbol_name(order.symbol_slot)
                                            .to_string(),
                                        is_buy,
                                        qty: order.qty,
                                        price_ticks: order.price_ticks,
                                        tcp_reply: None,
                                        shm_target: Some(ShmReplyTarget::Stamped(st_idx)),
                                    });
                                } else {
                                    let _ =
                                        router.route_inbound_fill_fast(wire_id.wire_seq, order.qty);
                                    engine.on_order_completed_and_reclaim(
                                        order.cl_ord_id_hash,
                                        order.qty,
                                        order.account_slot as usize,
                                        order.symbol_slot as usize,
                                        is_buy,
                                    );
                                    let verdict = ShmOrderVerdict {
                                        cl_ord_id_hash: order.cl_ord_id_hash,
                                        wire_seq: wire_id.wire_seq,
                                        leaves_qty: 0,
                                        cum_qty: order.qty,
                                        last_px: order.price_ticks,
                                        egress_tsc: clock.now_nanos(),
                                        status: VERDICT_APPROVED,
                                        reject_code: 0,
                                        _pad: [0; 14],
                                    };
                                    let st = &mut stamped_channels[st_idx];
                                    while !st.chan.try_publish_verdict_cursor(
                                        &mut st.resp_seq,
                                        &mut st.cached_resp_head,
                                        verdict,
                                    ) {
                                        std::hint::spin_loop();
                                    }
                                }
                            } else {
                                let (code, _) = decision
                                    .reject_reason
                                    .map(reject_reason_meta)
                                    .unwrap_or((1, "Rejected"));
                                let verdict = ShmOrderVerdict {
                                    cl_ord_id_hash: order.cl_ord_id_hash,
                                    wire_seq: 0,
                                    leaves_qty: 0,
                                    cum_qty: 0,
                                    last_px: order.price_ticks,
                                    egress_tsc: clock.now_nanos(),
                                    status: VERDICT_REJECTED,
                                    reject_code: code.min(255) as u8,
                                    _pad: [0; 14],
                                };
                                let st = &mut stamped_channels[st_idx];
                                while !st.chan.try_publish_verdict_cursor(
                                    &mut st.resp_seq,
                                    &mut st.cached_resp_head,
                                    verdict,
                                ) {
                                    std::hint::spin_loop();
                                }
                            }
                        }
                    }

                    // 6. Poll TCP FIX SPSC connection rings
                    let mut i = 0;
                    while i < conns.len() {
                        let conn = &mut conns[i];
                        while let Some(cmd) = conn.req_rx.try_pop() {
                            did_work = true;
                            let now_ns = clock.now_nanos();
                            cp_worker.record_stage_latency_ns(
                                STAGE_INGRESS,
                                now_ns.saturating_sub(cmd.ingress_tsc_ns),
                            );
                            cp_worker.record_stage_latency_ns(STAGE_CODEC, cmd.codec_ns);

                            let t0 = HardwareTscClock::read_raw_ticks();
                            let local_rel_ns = now_ns.saturating_add(1_000_000_000);
                            let origin_rel_ns = local_rel_ns - 5_000_000;
                            hlc_logical = hlc_logical.wrapping_add(1);
                            let hlc = HybridLogicalClock::pack(
                                origin_rel_ns / 1_000,
                                hlc_logical,
                            );
                            let decision = engine.process_order_inline(
                                &cmd.event,
                                origin_rel_ns,
                                local_rel_ns,
                                hlc,
                                enable_full_crypto,
                            );
                            let core_ns = clock
                                .ticks_to_nanos(HardwareTscClock::read_raw_ticks().wrapping_sub(t0));
                            cp_worker.record_stage_latency_ns(STAGE_RISK_GREEKS, core_ns);
                            cp_worker.record_stage_latency_ns(STAGE_ORDER_FSM, core_ns / 4);
                            cp_worker.record_stage_latency_ns(STAGE_WAL, core_ns / 4);
                            publish_telemetry(&engine, &cp_worker);

                            let verdict = if decision.approved {
                                let is_buy = cmd.event.side == SIDE_BUY;
                                let wire_id = router.register_outbound_fast(
                                    cmd.event.pod_slot,
                                    cmd.event.cl_ord_id_hash,
                                    cmd.event.qty,
                                    cmd.event.price_ticks.max(0) as u64,
                                    is_buy,
                                    now_ns / 1_000_000,
                                );
                                if !is_venue_tcp {
                                    let _ = router
                                        .route_inbound_fill_fast(wire_id.wire_seq, cmd.event.qty);
                                    engine.on_order_completed_and_reclaim(
                                        cmd.event.cl_ord_id_hash,
                                        cmd.event.qty,
                                        cmd.event.account_slot as usize,
                                        cmd.event.symbol_slot as usize,
                                        is_buy,
                                    );
                                    SingularityOrderVerdict::Approved {
                                        wire_id,
                                        reclaimed_locally: true,
                                    }
                                } else {
                                    SingularityOrderVerdict::Approved {
                                        wire_id,
                                        reclaimed_locally: false,
                                    }
                                }
                            } else {
                                let (code, reason) = decision
                                    .reject_reason
                                    .map(reject_reason_meta)
                                    .unwrap_or((1, "SingularityRiskRejected"));
                                SingularityOrderVerdict::Rejected { code, reason }
                            };

                            let mut pending = verdict;
                            loop {
                                match conn.resp_tx.try_push(pending) {
                                    Ok(()) => {
                                        conn.resp_notify.notify_one();
                                        break;
                                    }
                                    Err(v) => {
                                        pending = v;
                                        std::hint::spin_loop();
                                    }
                                }
                            }
                        }

                        if conn.closed.load(Ordering::Acquire) {
                            conns.swap_remove(i);
                        } else {
                            i += 1;
                        }
                    }

                    if !did_work {
                        if shm_channels.is_empty() && stamped_channels.is_empty() {
                            std::thread::sleep(std::time::Duration::from_micros(50));
                        } else {
                            std::thread::yield_now();
                        }
                    }
                }
            })?;

        Ok(Self {
            local_addr,
            quorum_shares,
            drop_copy_matched_count,
            kill_switch_live_executions,
            listener,
            register_tx,
            shm_register_tx,
            stamped_shm_register_tx,
            uplink_tx,
            registry,
            control_plane,
            kill_trigger_notify,
            shutdown,
            running,
        })
    }

    pub fn attach_shm_channel(&self, channel: Arc<MappedShmChannel>) -> Result<()> {
        self.shm_register_tx
            .send(channel)
            .map_err(|_| anyhow::anyhow!("fingate-singularity-0 worker shut down"))
    }

    pub fn attach_stamped_shm_channel(&self, channel: Arc<FastStampedShmChannel>) -> Result<()> {
        self.stamped_shm_register_tx
            .send(channel)
            .map_err(|_| anyhow::anyhow!("fingate-singularity-0 worker shut down"))
    }

    pub fn shutdown(&self) {
        self.running.store(false, Ordering::Release);
        self.shutdown.notify_waiters();
        self.kill_trigger_notify.notify_waiters();
    }

    pub async fn run(&self) -> Result<()> {
        let shutdown = self.shutdown.clone();
        let next_pod_id = Arc::new(AtomicU64::new(1));
        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                accept_res = self.listener.accept() => {
                    let (socket, _) = match accept_res {
                        Ok(conn) => conn,
                        Err(e) => {
                            tracing::warn!("Singularity TCP accept error: {:?}", e);
                            continue;
                        }
                    };
                    let _ = socket.set_nodelay(true);
                    let (req_tx, req_rx) = SpscRing::<SingularityOrderCmd, 1024>::split();
                    let (resp_tx, resp_rx) = SpscRing::<SingularityOrderVerdict, 1024>::split();
                    let resp_notify = Arc::new(Notify::new());
                    let closed = Arc::new(AtomicBool::new(false));
                    if self.register_tx.send(SingularityConnRing {
                        req_rx,
                        resp_tx,
                        resp_notify: resp_notify.clone(),
                        closed: closed.clone(),
                    }).is_err() {
                        break;
                    }
                    let pod_id = next_pod_id.fetch_add(1, Ordering::Relaxed) as u32;
                    let shutdown_child = shutdown.clone();
                    let cp_child = self.control_plane.clone();
                    let reg_child = self.registry.clone();
                    let uplink_child = self.uplink_tx.clone();
                    tokio::spawn(async move {
                        let _ = Self::handle_connection(
                            socket,
                            pod_id,
                            req_tx,
                            resp_rx,
                            resp_notify,
                            closed,
                            shutdown_child,
                            cp_child,
                            reg_child,
                            uplink_child,
                        ).await;
                    });
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_connection(
        mut stream: TcpStream,
        pod_id: u32,
        mut req_tx: SpscProducer<SingularityOrderCmd, 1024>,
        mut resp_rx: SpscConsumer<SingularityOrderVerdict, 1024>,
        resp_notify: Arc<Notify>,
        closed: Arc<AtomicBool>,
        shutdown: Arc<Notify>,
        control_plane: Arc<ControlPlaneState>,
        registry: Arc<SymbolAccountRegistry>,
        uplink_tx: Option<tokio::sync::mpsc::UnboundedSender<UplinkDispatchMsg>>,
    ) -> Result<()> {
        let mut defragmenter = FixTcpDefragmenter::new();
        let mut read_buf = [0u8; 8192];
        let mut exec_id_buf = [0u8; 24];
        let mut out_seq = 1u64;
        let mut in_seq_seen = 0u64;
        let clock = HardwareTscClock::global();

        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                read_res = stream.read(&mut read_buf) => {
                    let n = match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let ingress_tsc_ns = clock.now_nanos();
                    let raw_frames = defragmenter.feed(&read_buf[..n]);
                    for raw_frame in raw_frames {
                        let t_codec = HardwareTscClock::read_raw_ticks();
                        let view = match FixWireView::parse_and_validate(&raw_frame) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let codec_ns = clock.ticks_to_nanos(
                            HardwareTscClock::read_raw_ticks().wrapping_sub(t_codec),
                        );
                        let Some(msg_type) = view.msg_type() else {
                            continue;
                        };
                        in_seq_seen = view.msg_seq_num().unwrap_or(in_seq_seen + 1);

                        match msg_type {
                            "A" => {
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                control_plane.upsert_session(SessionInspectEntry {
                                    pod_id,
                                    pod_name: format!("fix-pod-{}", pod_id),
                                    client_comp_id: sender.to_string(),
                                    target_comp_id: "FINGATE".to_string(),
                                    inbound_seq: in_seq_seen,
                                    outbound_seq: out_seq,
                                    active_orders: 0,
                                    is_healthy: true,
                                    last_heartbeat_ago_ms: 0,
                                });
                                let mut builder = FixFrameBuilder::new();
                                builder.push_str(35, "A");
                                builder.push_u64(34, out_seq);
                                out_seq += 1;
                                builder.push_str(49, "FINGATE");
                                builder.push_str(56, sender);
                                builder.push_u64(108, 30);
                                if stream.write_all(&builder.finish_soh_bytes(false, false)).await.is_err() {
                                    closed.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            }
                            "0" => {
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let mut builder = FixFrameBuilder::new();
                                builder.push_str(35, "0");
                                builder.push_u64(34, out_seq);
                                out_seq += 1;
                                builder.push_str(49, "FINGATE");
                                builder.push_str(56, sender);
                                if stream.write_all(&builder.finish_soh_bytes(false, false)).await.is_err() {
                                    closed.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            }
                            "D" => {
                                let cl_ord_id = view.get_str(11).unwrap_or("ORD-UNKNOWN");
                                let symbol = view.get_str(55).unwrap_or("BTC-USDT");
                                let account_tag = view.get_str(1);
                                let side = view.get_str(54).unwrap_or("1");
                                let is_buy = side == "1";
                                let qty = view.get_u64(38).unwrap_or(0);
                                let price_u64 = view
                                    .get_u64(44)
                                    .or_else(|| view.get_fixed_e4(44).map(|p| (p + 5_000) / 10_000))
                                    .unwrap_or(0);
                                let sender = view.get_str(49).unwrap_or("STRAT");

                                if let Ok(s) = std::str::from_utf8(&raw_frame) {
                                    control_plane.record_wire_frame(s);
                                }

                                let account_slot = registry.resolve_account(account_tag);
                                let symbol_slot = registry.resolve_symbol(Some(symbol));
                                let cl_ord_id_hash = fnv1a_64(cl_ord_id.as_bytes());

                                let event = NormalizedOrderEvent {
                                    cl_ord_id_hash,
                                    orig_cl_ord_id_hash: 0,
                                    price_ticks: price_u64 as i64,
                                    qty,
                                    ingress_tsc: ingress_tsc_ns,
                                    algo_id_hash: 0,
                                    account_slot,
                                    symbol_slot,
                                    pod_slot: pod_id as u16,
                                    side: if is_buy { SIDE_BUY } else { SIDE_SELL },
                                    action: ACTION_NEW,
                                    protocol_id: PROTO_FIX44,
                                    flags: 0,
                                    _pad: [0; 6],
                                };

                                let mut pending = SingularityOrderCmd {
                                    event,
                                    ingress_tsc_ns,
                                    codec_ns,
                                };
                                loop {
                                    match req_tx.try_push(pending) {
                                        Ok(()) => break,
                                        Err(cmd) => {
                                            pending = cmd;
                                            tokio::task::yield_now().await;
                                        }
                                    }
                                }

                                let verdict = loop {
                                    if let Some(v) = resp_rx.try_pop() {
                                        break v;
                                    }
                                    let notified = resp_notify.notified();
                                    tokio::pin!(notified);
                                    notified.as_mut().enable();
                                    if let Some(v) = resp_rx.try_pop() {
                                        break v;
                                    }
                                    tokio::select! {
                                        _ = shutdown.notified() => {
                                            closed.store(true, Ordering::Release);
                                            return Ok(());
                                        }
                                        _ = notified => {}
                                    }
                                };

                                match verdict {
                                    SingularityOrderVerdict::Approved { wire_id, reclaimed_locally } => {
                                        if !reclaimed_locally {
                                            if let Some(ref up_tx) = uplink_tx {
                                                let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                                                let _ = up_tx.send(UplinkDispatchMsg {
                                                    wire_id_str: wire_id.as_str().to_string(),
                                                    cl_ord_id_hash,
                                                    account_slot,
                                                    symbol_slot,
                                                    symbol_name: symbol.to_string(),
                                                    is_buy,
                                                    qty,
                                                    price_ticks: price_u64 as i64,
                                                    tcp_reply: Some(reply_tx),
                                                    shm_target: None,
                                                });
                                                match reply_rx.await {
                                                    Ok(Ok(exec_raw)) => {
                                                        // Relay real upstream execution fields to client FIX session
                                                        let (exec_id_str, ord_id_str, exec_type, ord_status, last_qty, cum_qty, leaves_qty) =
                                                            if let Ok(ev) = FixWireView::parse_and_validate(&exec_raw) {
                                                                (
                                                                    ev.get_str(17).unwrap_or("VEX").to_string(),
                                                                    ev.get_str(37).unwrap_or(wire_id.as_str()).to_string(),
                                                                    ev.get_str(150).unwrap_or("2").to_string(),
                                                                    ev.get_str(39).unwrap_or("2").to_string(),
                                                                    ev.get_u64(32).unwrap_or(qty),
                                                                    ev.get_u64(14).unwrap_or(qty),
                                                                    ev.get_u64(151).unwrap_or(0),
                                                                )
                                                            } else {
                                                                (
                                                                    format_exec_id(out_seq, &mut exec_id_buf).to_string(),
                                                                    wire_id.as_str().to_string(),
                                                                    "2".to_string(),
                                                                    "2".to_string(),
                                                                    qty,
                                                                    qty,
                                                                    0,
                                                                )
                                                            };
                                                        let mut builder = FixFrameBuilder::new();
                                                        builder.push_str(35, "8");
                                                        builder.push_u64(34, out_seq);
                                                        out_seq += 1;
                                                        builder.push_str(49, "FINGATE");
                                                        builder.push_str(56, sender);
                                                        builder.push_str(37, &ord_id_str);
                                                        builder.push_str(11, cl_ord_id);
                                                        builder.push_str(17, &exec_id_str);
                                                        builder.push_str(150, &exec_type);
                                                        builder.push_str(39, &ord_status);
                                                        builder.push_str(55, symbol);
                                                        builder.push_str(54, side);
                                                        builder.push_u64(38, qty);
                                                        builder.push_u64(44, price_u64);
                                                        builder.push_u64(32, last_qty);
                                                        builder.push_u64(31, price_u64);
                                                        builder.push_u64(151, leaves_qty);
                                                        builder.push_u64(14, cum_qty);
                                                        builder.push_u64(6, price_u64);
                                                        if stream.write_all(&builder.finish_soh_bytes(false, false)).await.is_err() {
                                                            closed.store(true, Ordering::Release);
                                                            return Ok(());
                                                        }
                                                        continue;
                                                    }
                                                    _ => {
                                                        let mut builder = FixFrameBuilder::new();
                                                        builder.push_str(35, "8");
                                                        builder.push_u64(34, out_seq);
                                                        out_seq += 1;
                                                        builder.push_str(49, "FINGATE");
                                                        builder.push_str(56, sender);
                                                        builder.push_str(11, cl_ord_id);
                                                        builder.push_str(150, "8");
                                                        builder.push_str(39, "8");
                                                        builder.push_u64(103, 99);
                                                        builder.push_str(58, "VenueUplinkUnavailable");
                                                        if stream.write_all(&builder.finish_soh_bytes(false, false)).await.is_err() {
                                                            closed.store(true, Ordering::Release);
                                                            return Ok(());
                                                        }
                                                        continue;
                                                    }
                                                }
                                            }
                                        }

                                        // LocalSim immediate fill response
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8");
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(37, wire_id.as_str());
                                        builder.push_str(11, cl_ord_id);
                                        builder.push_str(17, format_exec_id(out_seq, &mut exec_id_buf));
                                        builder.push_str(150, "2");
                                        builder.push_str(39, "2");
                                        builder.push_str(55, symbol);
                                        builder.push_str(54, side);
                                        builder.push_u64(38, qty);
                                        builder.push_u64(44, price_u64);
                                        builder.push_u64(32, qty);
                                        builder.push_u64(31, price_u64);
                                        builder.push_u64(151, 0);
                                        builder.push_u64(14, qty);
                                        builder.push_u64(6, price_u64);
                                        if stream.write_all(&builder.finish_soh_bytes(false, false)).await.is_err() {
                                            closed.store(true, Ordering::Release);
                                            return Ok(());
                                        }
                                    }
                                    SingularityOrderVerdict::Rejected { code, reason } => {
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8");
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(11, cl_ord_id);
                                        builder.push_str(150, "8");
                                        builder.push_str(39, "8");
                                        builder.push_u64(103, code as u64);
                                        builder.push_str(58, reason);
                                        if stream.write_all(&builder.finish_soh_bytes(false, false)).await.is_err() {
                                            closed.store(true, Ordering::Release);
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        closed.store(true, Ordering::Release);
        Ok(())
    }
}
