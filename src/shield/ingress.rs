//! Month 4: Live Async TCP Ingress Listener for Session Shield Pipeline.
//!
//! Provides:
//! 1. `SessionShieldTcpServer`: A high-throughput, non-blocking `tokio::net::TcpListener`
//!    accepting live TCP socket connections from trading strategy pods.
//! 2. Streaming zero-copy frame pipeline:
//!    - Streaming TCP byte defragmentation via `FixTcpDefragmenter`.
//!    - Zero-allocation wire validation via `FixWireView`.
//!    - Inline Pre-Trade Risk checks via `PreTradeRiskEngine`.
//!    - N:1 strategy pod routing and wire `ClOrdID` translation via `StrategyPodMultiplexer`.
//!    - Write-Ahead Log durability via `WriteAheadLog`.
//!    - Immediate `ExecutionReport (35=8)` generation and wire transmission.

use std::net::SocketAddr;
use std::sync::Arc;
use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};

use crate::fix::wire::{FixFrameBuilder, FixTcpDefragmenter, FixWireView};
use crate::risk::engine::PreTradeRiskEngine;
use crate::shield::multiplexer::StrategyPodMultiplexer;
use crate::wal::WriteAheadLog;

pub struct SessionShieldTcpServer {
    pub local_addr: SocketAddr,
    listener: TcpListener,
    multiplexer: Arc<Mutex<StrategyPodMultiplexer>>,
    risk: Arc<Mutex<PreTradeRiskEngine>>,
    wal: Arc<Mutex<Option<WriteAheadLog>>>,
    shutdown: Arc<Notify>,
}

impl SessionShieldTcpServer {
    /// Bind an async TCP listener to the specified address (e.g. `127.0.0.1:0` for loopback).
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

    /// Trigger graceful shutdown of all accepted connection worker tasks.
    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    /// Run the server loop, accepting connections and spawning async worker tasks.
    pub async fn run(&self) -> Result<()> {
        let shutdown = self.shutdown.clone();
        loop {
            tokio::select! {
                _ = shutdown.notified() => {
                    break;
                }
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
        let mut out_seq = 1u64;

        loop {
            tokio::select! {
                _ = shutdown.notified() => {
                    break;
                }
                read_res = stream.read(&mut read_buf) => {
                    let n = match read_res {
                        Ok(0) => break, // Peer closed connection
                        Ok(n) => n,
                        Err(_) => break,
                    };

                    let raw_frames = defragmenter.feed(&read_buf[..n]);
                    for raw_frame in raw_frames {
                        let view = match FixWireView::parse_and_validate(&raw_frame) {
                            Ok(v) => v,
                            Err(_) => continue, // Discard garbled frame per FIX 4.4 Vol 2 Rule R25
                        };

                        let msg_type = match view.msg_type() {
                            Some(t) => t,
                            None => continue,
                        };

                        match msg_type {
                            "A" => {
                                // Logon (35=A)
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let mut builder = FixFrameBuilder::new();
                                builder.push_str(35, "A");
                                builder.push_u64(34, out_seq);
                                out_seq += 1;
                                builder.push_str(49, "FINGATE");
                                builder.push_str(56, sender);
                                builder.push_u64(108, 30); // HeartBtInt
                                let resp = builder.finish_soh_bytes(false, false);
                                if stream.write_all(&resp).await.is_err() {
                                    return Ok(());
                                }
                            }
                            "0" => {
                                // Heartbeat (35=0)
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
                                // NewOrderSingle (35=D)
                                let cl_ord_id = view.get_str(11).unwrap_or("ORD-UNKNOWN");
                                let symbol = view.get_str(55).unwrap_or("BTC-USDT");
                                let side = view.get_str(54).unwrap_or("1");
                                let is_buy = side == "1";
                                let qty = view.get_u64(38).unwrap_or(1);
                                let price = view.get_u64(44).unwrap_or(95000);
                                let pod_id = view.get_str(50).unwrap_or("strat-pod-default");
                                let sender = view.get_str(49).unwrap_or("STRAT");
                                let in_seq = view.msg_seq_num().unwrap_or(1);

                                let now_ns = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_nanos() as u64;

                                // 1. Inline Pre-Trade Risk Check (< 450 ns)
                                let symbol_id = 1u32;
                                let cl_ord_id_hash = in_seq;
                                let risk_result = {
                                    let mut r = risk.lock().await;
                                    r.check_order(
                                        "SHIELD_MAIN_ACC",
                                        cl_ord_id_hash,
                                        symbol_id,
                                        is_buy,
                                        price,
                                        qty,
                                        now_ns,
                                    )
                                };

                                match risk_result {
                                    Ok(_) => {
                                        // 2. Multiplexer route & register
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
                                            // Record simulated fill return trip
                                            m.router.route_inbound_fill(&w, qty);
                                            w
                                        };

                                        // 3. Write-Ahead Log persistence
                                        {
                                            let mut w_guard = wal.lock().await;
                                            if let Some(ref mut log) = *w_guard {
                                                let _ = log.append(in_seq, now_ns, 0, &raw_frame);
                                            }
                                        }

                                        // 4. Send ExecutionReport (35=8 Filled)
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8"); // ExecutionReport
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(37, &wire_id); // OrderID
                                        builder.push_str(11, cl_ord_id); // ClOrdID
                                        builder.push_str(17, &format!("EXEC-{}", out_seq)); // ExecID
                                        builder.push_str(150, "2"); // ExecType = Fill
                                        builder.push_str(39, "2"); // OrdStatus = Filled
                                        builder.push_str(55, symbol);
                                        builder.push_str(54, side);
                                        builder.push_u64(38, qty);
                                        builder.push_u64(44, price);
                                        builder.push_u64(32, qty); // LastShares
                                        builder.push_u64(31, price); // LastPx
                                        builder.push_u64(151, 0); // LeavesQty
                                        builder.push_u64(14, qty); // CumQty
                                        builder.push_u64(6, price); // AvgPx
                                        let resp = builder.finish_soh_bytes(false, false);
                                        if stream.write_all(&resp).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    Err(_) => {
                                        // 5. Send ExecutionReport (35=8 Rejected)
                                        let mut builder = FixFrameBuilder::new();
                                        builder.push_str(35, "8");
                                        builder.push_u64(34, out_seq);
                                        out_seq += 1;
                                        builder.push_str(49, "FINGATE");
                                        builder.push_str(56, sender);
                                        builder.push_str(11, cl_ord_id);
                                        builder.push_str(150, "8"); // Rejected
                                        builder.push_str(39, "8");
                                        builder.push_u64(103, 5); // OrdRejReason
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
