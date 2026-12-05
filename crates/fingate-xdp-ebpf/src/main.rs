//! Phase C6: Production Linux Kernel eBPF / XDP Packet Drop & AF_XDP Redirect Program (`aya-ebpf`).
//!
//! Attaches directly to the NIC driver RX ring (prior to Linux `sk_buff` allocation).
//! - Reads pinned BPF map `/sys/fs/bpf/fingate_kill_xdp` (`FINGATE_KILL_STATE[0]`).
//! - When `KillSwitchEngine` Layer 5 flips `FINGATE_KILL_STATE[0] = 1`, drops all monitored
//!   exchange TCP traffic in `< 500 ns` at driver ingress (`XDP_DROP`).
//! - When active and normal (`0`), redirects matching trading port packets to `AF_XDP` UMEM (`XSKMAP`).

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{Array, XskMap},
    programs::XdpContext,
};

const ETH_HLEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;

/// Pinned map at `/sys/fs/bpf/fingate_kill_xdp`:
/// - Index 0: Global kill switch bit (`0` = normal, `1` = hard XDP_DROP on RX).
/// - Index 1: Monitored trading destination port (host byte order matching `u16::from_be_bytes`, `0` = all TCP).
#[map(name = "FINGATE_KILL_STATE")]
static FINGATE_KILL_STATE: Array<u32> = Array::with_max_entries(4, 0);

/// `AF_XDP` Zero-Copy Socket redirect map (`XSKMAP`) keyed by RX queue index.
#[map(name = "FINGATE_XSK_MAP")]
static FINGATE_XSK_MAP: XskMap = XskMap::with_max_entries(64, 0);

#[xdp]
pub fn fingate_xdp_ingress(ctx: XdpContext) -> u32 {
    match try_fingate_xdp(ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[inline(always)]
fn try_fingate_xdp(ctx: XdpContext) -> Result<u32, ()> {
    // 1. Bounds-checked Ethernet EtherType check (IPv4)
    let eth_proto_ptr: *const [u8; 2] = ptr_at(&ctx, 12)?;
    let eth_proto = u16::from_be_bytes(unsafe { *eth_proto_ptr });
    if eth_proto != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }

    // 2. Bounds-checked IPv4 header (IHL + Protocol == TCP)
    let ver_ihl = unsafe { *ptr_at::<u8>(&ctx, ETH_HLEN)? };
    let ihl = ((ver_ihl & 0x0F) as usize) * 4;
    if ihl < 20 {
        return Ok(xdp_action::XDP_PASS);
    }
    let proto = unsafe { *ptr_at::<u8>(&ctx, ETH_HLEN + 9)? };
    if proto != IPPROTO_TCP {
        return Ok(xdp_action::XDP_PASS);
    }

    // 3. Bounds-checked TCP source/dest ports
    let dst_port_ptr: *const [u8; 2] = ptr_at(&ctx, ETH_HLEN + ihl + 2)?;
    let dst_port = u16::from_be_bytes(unsafe { *dst_port_ptr });

    // 4. Inspect Kill Switch Layer 5 bit in pinned BPF array
    let kill_flag = FINGATE_KILL_STATE.get(0).copied().unwrap_or(0);
    let watched_port = FINGATE_KILL_STATE.get(1).copied().unwrap_or(0) as u16;
    let port_matches = watched_port == 0 || dst_port == watched_port;

    if kill_flag != 0 && port_matches {
        // Hard driver-level discard before Linux sk_buff allocation
        return Ok(xdp_action::XDP_DROP);
    }

    // 5. Redirect active trading port packets to AF_XDP zero-copy user-space UMEM ring
    if watched_port != 0 && dst_port == watched_port {
        let rx_queue = unsafe { (*ctx.ctx).rx_queue_index };
        if let Ok(action) = FINGATE_XSK_MAP.redirect(rx_queue, 0) {
            return Ok(action);
        }
    }

    Ok(xdp_action::XDP_PASS)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
