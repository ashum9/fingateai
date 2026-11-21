#!/usr/bin/env bash
# Gap 1 (E1): FinGate Bare-Metal Linux Low-Latency Kernel-Bypass Tuning Script
# Target: Ubuntu/RHEL Linux >= 5.10 with Solarflare X2522 (ef_vi/CTPIO) or Intel E810 / ConnectX-6 (AF_XDP/DPDK)
# Usage: sudo bash scripts/tune_linux_low_latency.sh [nic_iface] [isolated_cores]
set -euo pipefail

NIC="${1:-eth0}"
ISOL_CORES="${2:-2-7}"

echo "[FinGate] Configuring bare-metal Linux low-latency environment (NIC=${NIC}, cores=${ISOL_CORES})..."

# 1. Disable CPU frequency scaling & C-state jitter (set performance governor)
if command -v cpupower >/dev/null 2>&1; then
  cpupower frequency-set -g performance || true
  cpupower idle-set -D 0 || true
else
  for gov in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
    [ -w "$gov" ] && echo performance > "$gov" || true
  done
fi

# 2. Allocate 2MB HugePages (1024 pages = 2 GB) for HugePageArena & AF_XDP/DPDK UMEM
echo 1024 > /proc/sys/vm/nr_hugepages || true

# 3. Stop irqbalance & disable NIC interrupt coalescing for minimum wire RTT
systemctl stop irqbalance 2>/dev/null || true
if command -v ethtool >/dev/null 2>&1 && [ -d "/sys/class/net/${NIC}" ]; then
  ethtool -C "${NIC}" rx-usecs 0 tx-usecs 0 adaptive-rx off adaptive-tx off || true
  ethtool -K "${NIC}" gro off lro off tso off gso off || true
fi

# 4. Load Linux kTLS module (SOL_TLS) for hardware/kernel TLS 1.3 offload
modprobe tls 2>/dev/null || true

# 5. Kernel socket & busy-poll tuning
sysctl -w net.core.busy_poll=50 2>/dev/null || true
sysctl -w net.core.busy_read=50 2>/dev/null || true
sysctl -w net.ipv4.tcp_low_latency=1 2>/dev/null || true
sysctl -w net.ipv4.tcp_nodelay=1 2>/dev/null || true

echo "[FinGate] Recommended GRUB kernel boot parameters for < 2 us p99.9:"
echo "  isolcpus=${ISOL_CORES} nohz_full=${ISOL_CORES} rcu_nocbs=${ISOL_CORES} intel_idle.max_cstate=0 processor.max_cstate=0 mitigations=off default_hugepagesz=2M hugepagesz=2M hugepages=1024"
echo "[FinGate] Tuning complete."
