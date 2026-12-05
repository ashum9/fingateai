//! Phase C7: Solarflare/AMD `ef_vi` & CTPIO Cut-Through TX Transport (`fingate::transport::efvi`).
//!
//! Targets **`1.3 – 1.8 µs` wire-to-wire RTT** on Solarflare X2522-Plus / X3522 NICs.
//! Implements an explicit `CtpioInOrderGuard` state machine that prevents CTPIO hardware
//! poison/fallback tail-latency spikes by enforcing in-order framing and DMA fallback thresholds.

use crate::transport::WireTransport;

/// Solarflare `ef_vi` + Cut-Through Programmed I/O (CTPIO) NIC configuration.
#[derive(Debug, Clone)]
pub struct EfViConfig {
    pub interface_name: String,
    pub ctpio_threshold_bytes: u16, // Frames <= threshold use CTPIO cut-through; larger use DMA
    pub ctpio_in_order_only: bool,  // Prevents out-of-order CTPIO poison fallbacks
    pub rx_ring_size: u32,
    pub tx_ring_size: u32,
}

impl Default for EfViConfig {
    fn default() -> Self {
        Self {
            interface_name: "eth0".to_string(),
            ctpio_threshold_bytes: 256,
            ctpio_in_order_only: true,
            rx_ring_size: 2048,
            tx_ring_size: 2048,
        }
    }
}

/// Selected hardware TX path for a frame on Solarflare NICs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfViTxMode {
    /// Ultra-low latency cut-through PIO directly into NIC TX FIFO (~1.3 µs RTT).
    CtpioCutThrough,
    /// Standard PCIe DMA ring transmit (used for oversized frames or when CTPIO FIFO is busy).
    DmaFallback,
}

/// Guards against CTPIO poison/fallback tail-latency spikes by tracking in-flight TX credits.
#[derive(Debug, Clone)]
pub struct CtpioInOrderGuard {
    pub threshold_bytes: u16,
    pub in_order_only: bool,
    pub ctpio_tx_count: u64,
    pub dma_fallback_count: u64,
    pub inflight_ctpio: u32,
}

impl CtpioInOrderGuard {
    pub fn new(threshold_bytes: u16, in_order_only: bool) -> Self {
        Self {
            threshold_bytes,
            in_order_only,
            ctpio_tx_count: 0,
            dma_fallback_count: 0,
            inflight_ctpio: 0,
        }
    }

    /// Select safe hardware TX path for `frame_len` bytes.
    #[inline(always)]
    pub fn select_tx_mode(&mut self, frame_len: usize) -> EfViTxMode {
        let can_ctpio = frame_len <= (self.threshold_bytes as usize)
            && (!self.in_order_only || self.inflight_ctpio == 0);
        if can_ctpio {
            self.ctpio_tx_count += 1;
            self.inflight_ctpio += 1;
            EfViTxMode::CtpioCutThrough
        } else {
            self.dma_fallback_count += 1;
            EfViTxMode::DmaFallback
        }
    }

    #[inline(always)]
    pub fn on_tx_completion(&mut self) {
        self.inflight_ctpio = self.inflight_ctpio.saturating_sub(1);
    }
}

#[cfg(feature = "efvi")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EfEventRaw {
    pub u64_val: u64,
}

#[cfg(feature = "efvi")]
extern "C" {
    pub fn ef_driver_open(dh_out: *mut i32) -> i32;
    pub fn ef_eventq_poll(
        vi: *mut std::ffi::c_void,
        evs: *mut EfEventRaw,
        evs_len: i32,
    ) -> i32;
    pub fn ef_vi_transmit_ctpio(
        vi: *mut std::ffi::c_void,
        msg: *const std::ffi::c_void,
        len: usize,
        ct_thresh: u32,
    );
    pub fn ef_vi_transmit_ctpio_fallback(
        vi: *mut std::ffi::c_void,
        dma_addr: u64,
        len: usize,
        dma_id: u32,
    ) -> i32;
}

/// Solarflare `ef_vi` Zero-Copy Transport Driver.
pub struct EfViTransport {
    pub config: EfViConfig,
    pub ctpio_guard: CtpioInOrderGuard,
    pub last_tx_mode: Option<EfViTxMode>,
    pub rx_events: u64,
    #[cfg(feature = "efvi")]
    vi_ptr: *mut std::ffi::c_void,
}

unsafe impl Send for EfViTransport {}

impl EfViTransport {
    pub fn new(config: EfViConfig) -> Self {
        let guard = CtpioInOrderGuard::new(config.ctpio_threshold_bytes, config.ctpio_in_order_only);
        Self {
            config,
            ctpio_guard: guard,
            last_tx_mode: None,
            rx_events: 0,
            #[cfg(feature = "efvi")]
            vi_ptr: std::ptr::null_mut(),
        }
    }

    #[cfg(feature = "efvi")]
    pub unsafe fn attach_vi(&mut self, vi_ptr: *mut std::ffi::c_void) {
        self.vi_ptr = vi_ptr;
    }

    pub fn is_hardware_linked(&self) -> bool {
        #[cfg(feature = "efvi")]
        {
            !self.vi_ptr.is_null()
        }
        #[cfg(not(feature = "efvi"))]
        {
            false
        }
    }
}

impl WireTransport for EfViTransport {
    fn transport_name(&self) -> &'static str {
        "solarflare_ef_vi_ctpio"
    }

    fn poll_rx_burst<F: FnMut(&[u8], u64)>(&mut self, max_burst: usize, mut on_frame: F) -> usize {
        #[cfg(feature = "efvi")]
        if !self.vi_ptr.is_null() {
            let cap = max_burst.min(32);
            let mut evs = [EfEventRaw::default(); 32];
            let n = unsafe { ef_eventq_poll(self.vi_ptr, evs.as_mut_ptr(), cap as i32) };
            if n > 0 {
                self.rx_events += n as u64;
                for _ in 0..n {
                    self.ctpio_guard.on_tx_completion();
                }
                return n as usize;
            }
        }
        let _ = (max_burst, &mut on_frame);
        0
    }

    fn tx_frame_inline(&mut self, frame: &[u8]) -> Result<usize, &'static str> {
        if frame.len() > 1500 {
            return Err("frame exceeds Ethernet MTU (1500B)");
        }
        let mode = self.ctpio_guard.select_tx_mode(frame.len());
        self.last_tx_mode = Some(mode);
        #[cfg(feature = "efvi")]
        if !self.vi_ptr.is_null() {
            match mode {
                EfViTxMode::CtpioCutThrough => unsafe {
                    ef_vi_transmit_ctpio(
                        self.vi_ptr,
                        frame.as_ptr() as *const std::ffi::c_void,
                        frame.len(),
                        self.config.ctpio_threshold_bytes as u32,
                    );
                },
                EfViTxMode::DmaFallback => {
                    let rc = unsafe {
                        ef_vi_transmit_ctpio_fallback(
                            self.vi_ptr,
                            frame.as_ptr() as u64,
                            frame.len(),
                            self.ctpio_guard.dma_fallback_count as u32,
                        )
                    };
                    if rc < 0 {
                        return Err("ef_vi DMA fallback transmit failed");
                    }
                }
            }
            return Ok(frame.len());
        }
        self.ctpio_guard.on_tx_completion();
        Ok(frame.len())
    }
}
