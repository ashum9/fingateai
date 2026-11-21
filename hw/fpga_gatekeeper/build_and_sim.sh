#!/usr/bin/env bash
set -euo pipefail

mkdir -p target/hw_sim
c++ -std=c++17 -Wall -Wextra -Werror hw/fpga_gatekeeper/sim_main.cpp -o target/hw_sim/fpga_abi_check
./target/hw_sim/fpga_abi_check

if command -v verilator >/dev/null 2>&1; then
  verilator --cc --exe --build -CFLAGS "-DWITH_VERILATOR -std=c++17" \
    --Mdir target/hw_sim/obj_dir \
    hw/fpga_gatekeeper/gatekeeper.sv hw/fpga_gatekeeper/sim_main.cpp
  ./target/hw_sim/obj_dir/Vfingate_edge_gatekeeper
else
  echo "[INFO] verilator not installed on this host; C++ BAR0 ABI verified and Rust behavioral 4-cycle twin covers HIL tests."
fi
