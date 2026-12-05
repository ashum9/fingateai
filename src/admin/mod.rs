pub mod control;

use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::backend::pool::BackendPool;
use crate::metrics::Metrics;
use control::ControlPlaneState;

const DASHBOARD_HTML: &str = include_str!("../dashboard.html");
const MAX_ADMIN_REQUEST_BYTES: usize = 64 * 1024;

/// Read a complete HTTP/1.1 request (headers + `Content-Length` body) with strict size & timeout bounds.
async fn read_full_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    let read_fut = async {
        loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_ADMIN_REQUEST_BYTES {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);

            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos);
                    let head_str = String::from_utf8_lossy(&buf[..pos]);
                    for line in head_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if pos + 4 + content_length > MAX_ADMIN_REQUEST_BYTES {
                        return None;
                    }
                }
            }

            if let Some(pos) = header_end {
                if buf.len() >= pos + 4 + content_length {
                    break;
                }
            }
        }

        let pos = header_end?;
        let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
        let body_start = pos + 4;
        let body_end = (body_start + content_length).min(buf.len());
        let body = String::from_utf8_lossy(&buf[body_start..body_end]).into_owned();
        Some((head, body))
    };

    tokio::time::timeout(std::time::Duration::from_secs(2), read_fut)
        .await
        .ok()
        .flatten()
}

/// Lightweight admin HTTP server — serves the dashboard and JSON stats.
/// Completely isolated from the data path.
pub fn start_admin_server(
    listen_addr: String,
    metrics: Arc<Metrics>,
    pools_map: HashMap<String, Arc<ArcSwap<BackendPool>>>,
    listener_addrs: HashMap<String, String>,
    start_time: Instant,
    cancel_token: CancellationToken,
    control_plane: Arc<ControlPlaneState>,
) {
    tokio::spawn(async move {
        let listener = match TcpListener::bind(&listen_addr).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("admin server failed to bind on {}: {}", listen_addr, e);
                return;
            }
        };
        tracing::info!("admin dashboard live at http://{}", listen_addr);

        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => {
                    tracing::info!("admin server shutting down");
                    break;
                }
                result = listener.accept() => {
                    match result {
                        Ok((mut stream, _)) => {
                            let metrics = metrics.clone();
                            let pools_map = pools_map.clone();
                            let listener_addrs = listener_addrs.clone();
                            let control_plane = control_plane.clone();
                            tokio::spawn(async move {
                                let Some((head, req_body)) = read_full_http_request(&mut stream).await else {
                                    return;
                                };
                                let first_line = head.lines().next().unwrap_or("");

                                // Control-plane routes (health probes, sessions, risk, kill switch).
                                let mut parts = first_line.split_whitespace();
                                let method = parts.next().unwrap_or("");
                                let path = parts.next().unwrap_or("");
                                if path == "/healthz" || path == "/readyz" || path.starts_with("/api/v1/") {
                                    let headers: HashMap<String, String> = head
                                        .lines()
                                        .skip(1)
                                        .filter_map(|l| l.split_once(':'))
                                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                                        .collect();
                                    let resp = control_plane.handle_request(method, path, &headers, &req_body);
                                    let _ = stream.write_all(&resp.to_http1_wire()).await;
                                    return;
                                }

                                let (status, content_type, body) = if first_line.starts_with("GET /api/stats") {
                                    let json = build_stats_json(&metrics, &pools_map, &listener_addrs, start_time);
                                    ("200 OK", "application/json", json)
                                } else if first_line.starts_with("GET / ") || first_line.starts_with("GET / HTTP") {
                                    ("200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.to_string())
                                } else {
                                    ("404 Not Found", "text/plain", "not found".to_string())
                                };

                                let response = format!(
                                    "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n{}",
                                    status,
                                    content_type,
                                    body.len(),
                                    body
                                );
                                let _ = stream.write_all(response.as_bytes()).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!("admin server accept error: {}", e);
                        }
                    }
                }
            }
        }
    });
}

fn build_stats_json(
    metrics: &Metrics,
    pools_map: &HashMap<String, Arc<ArcSwap<BackendPool>>>,
    listener_addrs: &HashMap<String, String>,
    start_time: Instant,
) -> String {
    let uptime = start_time.elapsed().as_secs();
    let active = metrics.active_connections.load(Ordering::Relaxed);
    let total = metrics.total_connections.load(Ordering::Relaxed);
    let peak = metrics.peak_active_connections.load(Ordering::Relaxed);
    let bytes_rx = metrics.bytes_rx.load(Ordering::Relaxed);
    let bytes_tx = metrics.bytes_tx.load(Ordering::Relaxed);
    let errors = metrics.connection_errors.load(Ordering::Relaxed);

    // Approximate CPS: total / uptime (simple but avoids extra state)
    let cps = if uptime > 0 { total / uptime } else { 0 };

    // Approximate throughput: bytes / uptime
    let throughput_rx = if uptime > 0 { bytes_rx / uptime } else { 0 };
    let throughput_tx = if uptime > 0 { bytes_tx / uptime } else { 0 };

    let mut pools_json = Vec::new();
    for (name, pool_swap) in pools_map {
        let pool = pool_swap.load();
        let listen = listener_addrs.get(name).cloned().unwrap_or_default();

        let mut backends_json = Vec::new();
        for inst in pool.instances() {
            backends_json.push(serde_json::json!({
                "address": inst.address().to_string(),
                "status": if inst.is_healthy() { "healthy" } else { "down" },
                "active_connections": inst.active_connections(),
                "total_served": inst.total_served(),
            }));
        }

        pools_json.push(serde_json::json!({
            "name": name,
            "listen": listen,
            "strategy": pool.strategy_name(),
            "healthy_count": pool.healthy_count(),
            "total_count": pool.instances().len(),
            "backends": backends_json,
        }));
    }

    let stats = serde_json::json!({
        "uptime_seconds": uptime,
        "active_connections": active,
        "total_connections": total,
        "peak_connections": peak,
        "connections_per_second": cps,
        "bytes_rx": bytes_rx,
        "bytes_tx": bytes_tx,
        "throughput_rx_per_sec": throughput_rx,
        "throughput_tx_per_sec": throughput_tx,
        "total_errors": errors,
        "pools": pools_json,
    });

    stats.to_string()
}
