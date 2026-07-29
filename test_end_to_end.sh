#!/bin/bash
echo "Building binaries..."
cargo build --bins > /dev/null 2>&1

echo "Starting backend servers..."
./target/debug/echo_server 9001 &
PID1=$!
./target/debug/echo_server 9002 &
PID2=$!
./target/debug/echo_server 9003 &
PID3=$!
sleep 1

echo "Starting Gateway..."
./target/debug/traffic_gateway &
GW_PID=$!
sleep 1

echo "Sending 6 requests to Gateway (Port 8081 - Round Robin)..."
for i in {1..6}; do
    echo "Request $i" | nc localhost 8081
    sleep 0.2
done

echo "Cleaning up..."
kill $PID1 $PID2 $PID3 $GW_PID
