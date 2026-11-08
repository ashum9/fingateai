#!/usr/bin/env bash
set -e

echo "=== FinGate Phase 0 Benchmark Execution ==="
echo "Compiling release binaries..."
cargo build --release --bin traffic_gateway --bin echo_server --bin openloop_loadtest

PORT=9181
BACKEND_PORT=9281

echo "Starting Echo Backend on port ${BACKEND_PORT}..."
./target/release/echo_server ${BACKEND_PORT} &
ECHO_PID=$!

cleanup() {
    echo "Cleaning up background processes..."
    kill -9 ${ECHO_PID} 2>/dev/null || true
    kill -9 ${GATEWAY_PID} 2>/dev/null || true
}
trap cleanup EXIT

sleep 1

echo "Generating temporary gateway config..."
TMP_CONFIG=$(mktemp)
cat <<EOF > ${TMP_CONFIG}
[global]
max_connections = 10000

[[listeners]]
name = "phase0-test"
listen = "127.0.0.1:${PORT}"
backends = ["127.0.0.1:${BACKEND_PORT}"]
strategy = "round_robin"
connect_timeout_ms = 1000

[listeners.health_check]
enabled = false
interval_ms = 2000
timeout_ms = 500
healthy_threshold = 2
unhealthy_threshold = 3
EOF

echo "Starting FinGate Traffic Gateway on port ${PORT}..."
./target/release/traffic_gateway ${TMP_CONFIG} &
GATEWAY_PID=$!

sleep 2

echo "Running Phase 0 Open-Loop Latency Knee Curve Benchmark..."
./target/release/openloop_loadtest \
    --target "127.0.0.1:${PORT}" \
    --connections 10 \
    --duration 2 \
    --sweep \
    --sweep-step 10000 \
    --max-rate 50000

echo "=== Phase 0 Benchmark Execution Finished Successfully ==="
