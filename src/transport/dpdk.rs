//! Phase C7: Bare-Metal DPDK Userspace Polling Transport Backend (`fingate::transport::dpdk`).
//!
//! Targets **`1.5 – 2.5 µs` wire-to-wire RTT** on bare-metal Intel/Mellanox NICs (parity with OnixS C++).
//! - Exposes C-ABI compatible `DpdkPortConfig` and `RteMbufSlice` descriptors.
//! - Feature-gated `#[cfg(feature = "dpdk")]` FFI bindings to `librte_eal` / `librte_ethdev`.

use crate::transport::WireTransport;

/// Bare-metal DPDK NIC port & HugePage mempool configuration.
#[derive(Debug, Clone)]
pub struct DpdkPortConfig {
    pub port_id: u16,
    pub rx_queue_id: u16,
    pub tx_queue_id: u16,
    pub nb_mbufs: u32,
    pub mbuf_cache_size: u32,
    pub burst_size: u16,
    pub isolated_lcore_id: usize,
}

impl Default for DpdkPortConfig {
    fn default() -> Self {
        Self {
            port_id: 0,
            rx_queue_id: 0,
            tx_queue_id: 0,
            nb_mbufs: 8192,
            mbuf_cache_size: 256,
            burst_size: 32,
            isolated_lcore_id: 2,
        }
    }
}

/// Minimal `#[repr(C)]` descriptor modeling an `rte_mbuf` packet data view.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct RteMbufDescriptor {
    pub buf_addr: usize,
    pub data_off: u16,
    pub data_len: u16,
    pub pkt_len: u32,
    pub port: u16,
    pub rx_timestamp: u64,
}

#[cfg(feature = "dpdk")]
extern "C" {
    pub fn rte_eal_init(argc: i32, argv: *mut *mut std::ffi::c_char) -> i32;
    pub fn rte_pktmbuf_alloc(mp: *mut std::ffi::c_void) -> *mut RteMbufDescriptor;
    pub fn rte_pktmbuf_free(m: *mut RteMbufDescriptor);
    pub fn rte_eth_rx_burst(
        port_id: u16,
        queue_id: u16,
        rx_pkts: *mut *mut RteMbufDescriptor,
        nb_pkts: u16,
    ) -> u16;
    pub fn rte_eth_tx_burst(
        port_id: u16,
        queue_id: u16,
        tx_pkts: *mut *mut RteMbufDescriptor,
        nb_pkts: u16,
    ) -> u16;
}

/// DPDK Polling Transport Driver.
/// When compiled with `--features dpdk` and attached to an initialized `rte_mempool`,
/// dispatches real `rte_eth_rx_burst` / `rte_eth_tx_burst` calls. Without `--features dpdk`
/// (or with `mempool_ptr == null`), operates in deterministic dry-run mode.
pub struct DpdkTransport {
    pub config: DpdkPortConfig,
    pub rx_packets: u64,
    pub tx_packets: u64,
    #[cfg(feature = "dpdk")]
    mempool_ptr: *mut std::ffi::c_void,
}

unsafe impl Send for DpdkTransport {}

impl DpdkTransport {
    pub fn new(config: DpdkPortConfig) -> Self {
        Self {
            config,
            rx_packets: 0,
            tx_packets: 0,
            #[cfg(feature = "dpdk")]
            mempool_ptr: std::ptr::null_mut(),
        }
    }

    /// Attach an initialized DPDK `rte_mempool*` for live bare-metal RX/TX burst I/O.
    #[cfg(feature = "dpdk")]
    pub unsafe fn attach_mempool(&mut self, mempool_ptr: *mut std::ffi::c_void) {
        self.mempool_ptr = mempool_ptr;
    }

    /// Returns `true` only when linked against live DPDK libraries (`--features dpdk`)
    /// AND attached to a non-null `rte_mempool`.
    pub fn is_hardware_linked(&self) -> bool {
        #[cfg(feature = "dpdk")]
        {
            !self.mempool_ptr.is_null()
        }
        #[cfg(not(feature = "dpdk"))]
        {
            false
        }
    }
}

impl WireTransport for DpdkTransport {
    fn transport_name(&self) -> &'static str {
        "dpdk_userspace_poll"
    }

    fn poll_rx_burst<F: FnMut(&[u8], u64)>(&mut self, max_burst: usize, mut on_frame: F) -> usize {
        #[cfg(feature = "dpdk")]
        if !self.mempool_ptr.is_null() {
            let burst_cap = max_burst.min(64).min(self.config.burst_size as usize);
            let mut pkts: [*mut RteMbufDescriptor; 64] = [std::ptr::null_mut(); 64];
            let nb = unsafe {
                rte_eth_rx_burst(
                    self.config.port_id,
                    self.config.rx_queue_id,
                    pkts.as_mut_ptr(),
                    burst_cap as u16,
                ) as usize
            };
            let tsc = crate::env::HardwareTscClock::read_raw_ticks();
            for &mbuf in &pkts[..nb] {
                if !mbuf.is_null() {
                    unsafe {
                        let d = &*mbuf;
                        let data_ptr = (d.buf_addr + d.data_off as usize) as *const u8;
                        let slice = std::slice::from_raw_parts(data_ptr, d.data_len as usize);
                        on_frame(slice, if d.rx_timestamp != 0 { d.rx_timestamp } else { tsc });
                        rte_pktmbuf_free(mbuf);
                    }
                }
            }
            self.rx_packets += nb as u64;
            return nb;
        }
        let _ = (max_burst, &mut on_frame);
        0
    }

    fn tx_frame_inline(&mut self, frame: &[u8]) -> Result<usize, &'static str> {
        if frame.len() > 1500 {
            return Err("frame exceeds Ethernet MTU (1500B)");
        }
        #[cfg(feature = "dpdk")]
        if !self.mempool_ptr.is_null() {
            unsafe {
                let mbuf = rte_pktmbuf_alloc(self.mempool_ptr);
                if mbuf.is_null() {
                    return Err("DPDK rte_pktmbuf_alloc returned NULL");
                }
                let d = &mut *mbuf;
                let dst_ptr = (d.buf_addr + d.data_off as usize) as *mut u8;
                std::ptr::copy_nonoverlapping(frame.as_ptr(), dst_ptr, frame.len());
                d.data_len = frame.len() as u16;
                d.pkt_len = frame.len() as u32;
                let mut tx_arr = [mbuf];
                let sent = rte_eth_tx_burst(
                    self.config.port_id,
                    self.config.tx_queue_id,
                    tx_arr.as_mut_ptr(),
                    1,
                );
                if sent == 0 {
                    rte_pktmbuf_free(mbuf);
                    return Err("DPDK TX ring full");
                }
            }
        }
        self.tx_packets += 1;
        Ok(frame.len())
    }
}
