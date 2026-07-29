#!/bin/bash

# Exit on error
set -e

echo "=== Building gateway and echo servers ==="
cargo build --release --quiet
cp target/release/traffic_gateway ./
cp target/release/echo_server ./

echo "=== Starting 3 Backend Echo Servers ==="
./echo_server 9001 &
PID_B1=$!
./echo_server 9002 &
PID_B2=$!
./echo_server 9003 &
PID_B3=$!
sleep 1

echo "=== Setting up initial gateway.toml (3 backends) ==="
cat << 'EOF' > gateway.toml
[global]
max_connections = 1000

[[listeners]]
name = "hot_reload_test"
listen = "127.0.0.1:8080"
backends = ["127.0.0.1:9001", "127.0.0.1:9002", "127.0.0.1:9003"]
strategy = "round_robin"
connect_timeout_ms = 1000

[listeners.health_check]
enabled = true
interval_ms = 2000
timeout_ms = 500
healthy_threshold = 2
unhealthy_threshold = 3
EOF

echo "=== Starting Gateway ==="
./traffic_gateway > gateway_reload.log 2>&1 &
PID_GW=$!
sleep 1

# Cleanup function to kill all background processes when script exits
cleanup() {
    echo "=== Cleaning up processes ==="
    kill $PID_GW $PID_B1 $PID_B2 $PID_B3 2>/dev/null || true
    wait $PID_GW $PID_B1 $PID_B2 $PID_B3 2>/dev/null || true
}
trap cleanup EXIT

echo "=== TEST 1: Initial state ==="
echo "Sending 6 requests, should distribute across 9001, 9002, 9003"
for i in {1..6}; do
    echo "req$i" | nc 127.0.0.1 8080
    sleep 0.1
done

echo ""
echo "=== TEST 1: Hot Reload (Removing 9003) ==="
cat << 'EOF' > gateway.toml
[global]
max_connections = 1000

[[listeners]]
name = "hot_reload_test"
listen = "127.0.0.1:8080"
backends = ["127.0.0.1:9001", "127.0.0.1:9002"]
strategy = "round_robin"
connect_timeout_ms = 1000

[listeners.health_check]
enabled = true
interval_ms = 2000
timeout_ms = 500
healthy_threshold = 2
unhealthy_threshold = 3
EOF

echo "Sending SIGHUP to Gateway ($PID_GW)..."
kill -HUP $PID_GW
sleep 1 # wait for reload to process

echo "Sending 4 requests, should ONLY hit 9001, 9002"
for i in {1..4}; do
    echo "req_new$i" | nc 127.0.0.1 8080
    sleep 0.1
done

echo ""
echo "=== TEST 2: Safety Test (Invalid Config) ==="
echo "Writing invalid config (bad IP address)..."
cat << 'EOF' > gateway.toml
[global]
max_connections = 1000

[[listeners]]
name = "hot_reload_test"
listen = "127.0.0.1:8080"
backends = ["not-an-ip-address:9999"]
strategy = "round_robin"
connect_timeout_ms = 1000

[listeners.health_check]
enabled = true
interval_ms = 2000
timeout_ms = 500
healthy_threshold = 2
unhealthy_threshold = 3
EOF

echo "Sending SIGHUP to Gateway ($PID_GW)..."
kill -HUP $PID_GW
sleep 1

# Check if gateway is still alive
if kill -0 $PID_GW 2>/dev/null; then
    echo "Gateway survived the invalid config! (Passed)"
else
    echo "Gateway CRASHED! (Failed)"
    exit 1
fi

echo "Sending 2 requests, should still hit old config (9001, 9002)"
for i in {1..2}; do
    echo "req_safety$i" | nc 127.0.0.1 8080
    sleep 0.1
done

echo ""
echo "=== TEST 3: Existing Connections Survive Reload ==="
echo "Starting a slow connection in the background..."
# A python script that opens connection, sleeps, writes data, reads response
cat << 'EOF' > slow_client.py
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("127.0.0.1", 8080))
time.sleep(2) # Sleep while reload happens
s.sendall(b"slow_req\n")
print(s.recv(1024).decode().strip())
s.close()
EOF

python3 slow_client.py &
SLOW_PID=$!
sleep 0.5

echo "Restoring valid config with 3 backends while slow connection is active..."
cat << 'EOF' > gateway.toml
[global]
max_connections = 1000

[[listeners]]
name = "hot_reload_test"
listen = "127.0.0.1:8080"
backends = ["127.0.0.1:9001", "127.0.0.1:9002", "127.0.0.1:9003"]
strategy = "round_robin"
connect_timeout_ms = 1000

[listeners.health_check]
enabled = true
interval_ms = 2000
timeout_ms = 500
healthy_threshold = 2
unhealthy_threshold = 3
EOF

echo "Sending SIGHUP to Gateway ($PID_GW)..."
kill -HUP $PID_GW

echo "Waiting for slow connection to finish..."
wait $SLOW_PID
echo "Slow connection finished successfully! (Passed)"

echo ""
echo "=== All Tests Passed Successfully! ==="
echo "Here are the relevant gateway logs showing the reload events:"
grep -i "reload" gateway_reload.log || true
