#!/bin/bash
set -e

# Start services
pkill -f traffic_gateway || true
pkill -f echo_server || true
sleep 1

./target/release/echo_server 9001 > /dev/null 2>&1 &
./target/release/echo_server 9002 > /dev/null 2>&1 &
./target/release/echo_server 9003 > /dev/null 2>&1 &
cargo run --release --bin traffic_gateway > gateway.log 2>&1 &
sleep 2

echo "=== VERIFY E: Isolation (Hammer test) ==="
cargo run --release --bin loadtest -- --target 127.0.0.1:8080 --connections 50 --duration 10 > loadtest.log 2>&1 &
LOADTEST_PID=$!
sleep 2

# Hammer it
for i in $(seq 1 100); do curl -s http://127.0.0.1:9090/api/stats > /dev/null & done;

# Wait ONLY for loadtest
wait $LOADTEST_PID

cat loadtest.log | grep -A5 "Test Complete" || cat loadtest.log

echo "=== VERIFY F: Graceful Shutdown ==="
pkill -INT -f traffic_gateway
sleep 2
grep "admin server shutting down" gateway.log || echo "Not found in logs!"

pkill -f echo_server || true
