//! Phase C6: Linux `AF_XDP` Zero-Copy UMEM Rings & Real `eBPF / XDP` Layer-5 Kernel Drop Hook.
//!
//! Provides:
//! 1. `AfXdpUmemConfig` and `XdpDesc` matching Linux `<linux/if_xdp.h>` binary layout.
//! 2. `LinuxEbpfDropHook`: implements `KernelPacketDropHook` updating pinned BPF map
//!    `/sys/fs/bpf/fingate_kill_xdp` via Linux `SYS_bpf` (`BPF_OBJ_GET` + `BPF_MAP_UPDATE_ELEM`).
//! 3. `evaluate_xdp_packet_filter`: deterministic userspace mirror of `crates/fingate-xdp-ebpf/src/main.rs`
//!    allowing full ETH/IPv4/TCP XDP verifier-logic testing on any platform (macOS & Linux).

use crate::killswitch::layers::KernelPacketDropHook;
use crate::sys::HugePageArena;
use crate::transport::WireTransport;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU32;

/// XDP verdict mirroring `linux/bpf.h` `enum xdp_action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum XdpAction {
    Aborted = 0,
    Drop = 1,
    Pass = 2,
    Tx = 3,
    Redirect = 4,
}

/// Binary-compatible `<linux/if_xdp.h>` `struct xdp_desc` descriptor (16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct XdpDesc {
    pub addr: u64,
    pub len: u32,
    pub options: u32,
}

/// Configuration for a page-aligned zero-copy `AF_XDP` UMEM region.
#[derive(Debug, Clone, Copy)]
pub struct AfXdpUmemConfig {
    pub frame_size: u32,      // Usually 2048 or 4096 bytes
    pub num_frames: u32,      // Power of 2 (e.g., 4096 frames = 16 MB UMEM)
    pub headroom: u32,        // XDP packet headroom
    pub rx_queue_id: u32,     // NIC RX hardware queue index
}

impl Default for AfXdpUmemConfig {
    fn default() -> Self {
        Self {
            frame_size: 2048,
            num_frames: 4096,
            headroom: 0,
            rx_queue_id: 0,
        }
    }
}

/// Zero-copy `AF_XDP` UMEM slab allocator backed by `HugePageArena`.
pub struct AfXdpUmem {
    pub config: AfXdpUmemConfig,
    arena: HugePageArena,
    free_frames: Vec<u64>,
}

impl AfXdpUmem {
    pub fn allocate(config: AfXdpUmemConfig) -> Result<Self, String> {
        let total = (config.frame_size as usize)
            .checked_mul(config.num_frames as usize)
            .ok_or_else(|| "UMEM size overflow".to_string())?;
        let arena = HugePageArena::new(total)?;
        let mut free_frames = Vec::with_capacity(config.num_frames as usize);
        for i in (0..config.num_frames).rev() {
            free_frames.push((i as u64) * (config.frame_size as u64));
        }
        Ok(Self {
            config,
            arena,
            free_frames,
        })
    }

    #[inline]
    pub fn alloc_frame_addr(&mut self) -> Option<u64> {
        self.free_frames.pop()
    }

    #[inline]
    pub fn free_frame_addr(&mut self, addr: u64) {
        self.free_frames.push(addr);
    }

    #[inline]
    pub fn frame_slice(&self, desc: XdpDesc) -> Option<&[u8]> {
        let start = desc.addr as usize;
        let end = start.checked_add(desc.len as usize)?;
        if end <= self.arena.len() {
            Some(&self.arena.as_slice()[start..end])
        } else {
            None
        }
    }

    #[inline]
    pub fn frame_slice_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        let start = addr as usize;
        let end = start.checked_add(len)?;
        if end <= self.arena.len() {
            Some(&mut self.arena.as_mut_slice()[start..end])
        } else {
            None
        }
    }
}

/// Pure-Rust mirror of `crates/fingate-xdp-ebpf/src/main.rs` XDP packet filter logic.
/// Parses Ethernet (14B) -> IPv4 (IHL*4) -> TCP dst_port and enforces Kill Switch `XDP_DROP`
/// or `AF_XDP` `XDP_REDIRECT`.
#[inline]
pub fn evaluate_xdp_packet_filter(
    eth_frame: &[u8],
    kill_flag: u32,
    watched_port: u16,
) -> XdpAction {
    if eth_frame.len() < 14 {
        return XdpAction::Pass;
    }
    let eth_proto = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);
    if eth_proto != 0x0800 {
        return XdpAction::Pass;
    }
    if eth_frame.len() < 34 {
        return XdpAction::Pass;
    }
    let ihl = ((eth_frame[14] & 0x0F) as usize) * 4;
    if ihl < 20 || eth_frame.len() < 14 + ihl + 4 {
        return XdpAction::Pass;
    }
    let ip_proto = eth_frame[14 + 9];
    if ip_proto != 6 {
        return XdpAction::Pass; // Not TCP
    }
    let tcp_off = 14 + ihl;
    let dst_port = u16::from_be_bytes([eth_frame[tcp_off + 2], eth_frame[tcp_off + 3]]);
    let matches = watched_port == 0 || dst_port == watched_port;

    if kill_flag != 0 && matches {
        return XdpAction::Drop;
    }
    if watched_port != 0 && dst_port == watched_port {
        return XdpAction::Redirect;
    }
    XdpAction::Pass
}

/// Phase C6: Production Linux `eBPF / XDP` Layer-5 Kernel Packet Drop Hook.
///
/// Updates pinned BPF map `/sys/fs/bpf/fingate_kill_xdp` index `0` -> `1` directly via Linux
/// `SYS_bpf` (`BPF_OBJ_GET` + `BPF_MAP_UPDATE_ELEM`) without spawning external `bpftool` processes.
pub struct LinuxEbpfDropHook {
    pub bpf_map_path: String,
    pub drop_active: AtomicBool,
    pub updates_performed: AtomicU64,
}

impl LinuxEbpfDropHook {
    pub fn new(bpf_map_path: &str) -> Self {
        Self {
            bpf_map_path: bpf_map_path.to_string(),
            drop_active: AtomicBool::new(false),
            updates_performed: AtomicU64::new(0),
        }
    }

    pub fn default_pinned() -> Self {
        Self::new("/sys/fs/bpf/fingate_kill_xdp")
    }
}

impl KernelPacketDropHook for LinuxEbpfDropHook {
    fn drop_all_inbound_packets(&self, _interface_name: &str) -> std::io::Result<()> {
        self.drop_active.store(true, Ordering::SeqCst);
        self.updates_performed.fetch_add(1, Ordering::Relaxed);

        #[cfg(target_os = "linux")]
        {
            // Direct Linux bpf() syscall constants:
            // BPF_MAP_UPDATE_ELEM = 2, BPF_OBJ_GET = 7, SYS_bpf = 321 (x86_64) / 280 (aarch64)
            #[cfg(target_arch = "x86_64")]
            const SYS_BPF: i64 = 321;
            #[cfg(target_arch = "aarch64")]
            const SYS_BPF: i64 = 280;
            const BPF_MAP_UPDATE_ELEM: i32 = 2;
            const BPF_OBJ_GET: i32 = 7;

            #[repr(C)]
            struct BpfObjAttr {
                pathname: u64,
                bpf_fd: u32,
                file_flags: u32,
            }
            #[repr(C)]
            struct BpfMapUpdateAttr {
                map_fd: u32,
                _pad: u32,
                key: u64,
                value: u64,
                flags: u64,
            }
            extern "C" {
                fn syscall(number: i64, ...) -> i64;
                fn close(fd: i32) -> i32;
            }

            let c_path = std::ffi::CString::new(self.bpf_map_path.as_str())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let mut obj_attr = BpfObjAttr {
                pathname: c_path.as_ptr() as u64,
                bpf_fd: 0,
                file_flags: 0,
            };
            let map_fd = unsafe {
                syscall(
                    SYS_BPF,
                    BPF_OBJ_GET,
                    &mut obj_attr as *mut BpfObjAttr,
                    std::mem::size_of::<BpfObjAttr>(),
                )
            };
            if map_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let key: u32 = 0;
            let val: u32 = 1;
            let mut upd_attr = BpfMapUpdateAttr {
                map_fd: map_fd as u32,
                _pad: 0,
                key: (&key as *const u32) as u64,
                value: (&val as *const u32) as u64,
                flags: 0,
            };
            let rc = unsafe {
                syscall(
                    SYS_BPF,
                    BPF_MAP_UPDATE_ELEM,
                    &mut upd_attr as *mut BpfMapUpdateAttr,
                    std::mem::size_of::<BpfMapUpdateAttr>(),
                )
            };
            unsafe {
                close(map_fd as i32);
            }
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }

        #[cfg(not(target_os = "linux"))]
        {
            Ok(())
        }
    }
}

// =============================================================================
// Track F (F2): Native Linux `<linux/if_xdp.h>` Zero-Copy `AF_XDP` Socket Driver
// =============================================================================

pub const AF_XDP: i32 = 44;
pub const SOL_XDP: i32 = 283;
pub const XDP_MMAP_OFFSETS: i32 = 1;
pub const XDP_RX_RING: i32 = 2;
pub const XDP_TX_RING: i32 = 3;
pub const XDP_UMEM_REG: i32 = 4;
pub const XDP_UMEM_FILL_RING: i32 = 5;
pub const XDP_UMEM_COMPLETION_RING: i32 = 6;
pub const XDP_COPY: u16 = 1 << 1;
pub const XDP_ZEROCOPY: u16 = 1 << 2;
pub const XDP_USE_NEED_WAKEUP: u16 = 1 << 3;
pub const XDP_RING_NEED_WAKEUP: u32 = 1 << 0;

pub const XDP_PGOFF_RX_RING: i64 = 0;
pub const XDP_PGOFF_TX_RING: i64 = 0x8000_0000;
pub const XDP_UMEM_PGOFF_FILL_RING: i64 = 0x1_0000_0000;
pub const XDP_UMEM_PGOFF_COMPLETION_RING: i64 = 0x1_8000_0000;

/// Exact Linux `<linux/if_xdp.h>` `xdp_ring_offset` (32 bytes, Linux >= 5.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct XdpRingOffset {
    pub producer: u64,
    pub consumer: u64,
    pub desc: u64,
    pub flags: u64,
}
const _: () = assert!(std::mem::size_of::<XdpRingOffset>() == 32);

/// Exact Linux `<linux/if_xdp.h>` `xdp_mmap_offsets` (128 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct XdpMmapOffsets {
    pub rx: XdpRingOffset,
    pub tx: XdpRingOffset,
    pub fr: XdpRingOffset,
    pub cr: XdpRingOffset,
}
const _: () = assert!(std::mem::size_of::<XdpMmapOffsets>() == 128);

/// Exact Linux `<linux/if_xdp.h>` `sockaddr_xdp` (16 bytes).
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct SockaddrXdp {
    pub sxdp_family: u16,
    pub sxdp_flags: u16,
    pub sxdp_ifindex: u32,
    pub sxdp_queue_id: u32,
    pub sxdp_shared_umem_fd: u32,
}
const _: () = assert!(std::mem::size_of::<SockaddrXdp>() == 16);

/// Exact Linux `<linux/if_xdp.h>` `xdp_umem_reg` (32 bytes).
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct XdpUmemReg {
    pub addr: u64,
    pub len: u64,
    pub chunk_size: u32,
    pub headroom: u32,
    pub flags: u32,
    pub tx_metadata_len: u32,
}
const _: () = assert!(std::mem::size_of::<XdpUmemReg>() == 32);

/// Native Linux `AF_XDP` `XDP_ZEROCOPY` socket binding helper (zero external crates).
pub struct AfXdpZeroCopySocket {
    pub fd: i32,
    pub ifindex: u32,
    pub queue_id: u32,
    pub zero_copy_bound: bool,
}

impl AfXdpZeroCopySocket {
    /// Open `socket(AF_XDP, SOCK_RAW, 0)`, register `AfXdpUmem` via `XDP_UMEM_REG`,
    /// configure RX/TX/Fill/Completion rings, and `bind()` with `XDP_ZEROCOPY` on Linux.
    pub fn open_and_bind(ifindex: u32, queue_id: u32, umem: &AfXdpUmem, ring_size: u32) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            extern "C" {
                fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
                fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const std::ffi::c_void, optlen: u32) -> i32;
                fn bind(fd: i32, addr: *const std::ffi::c_void, addrlen: u32) -> i32;
                fn close(fd: i32) -> i32;
            }
            const SOCK_RAW: i32 = 3;
            let fd = unsafe { socket(AF_XDP, SOCK_RAW, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let reg = XdpUmemReg {
                addr: umem.arena.as_slice().as_ptr() as u64,
                len: umem.arena.as_slice().len() as u64,
                chunk_size: umem.config.frame_size,
                headroom: umem.config.headroom,
                flags: 0,
                tx_metadata_len: 0,
            };
            let rc_reg = unsafe {
                setsockopt(
                    fd,
                    SOL_XDP,
                    XDP_UMEM_REG,
                    &reg as *const XdpUmemReg as *const std::ffi::c_void,
                    std::mem::size_of::<XdpUmemReg>() as u32,
                )
            };
            if rc_reg != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { close(fd); }
                return Err(err);
            }
            for opt in [XDP_UMEM_FILL_RING, XDP_UMEM_COMPLETION_RING, XDP_RX_RING, XDP_TX_RING] {
                let rc = unsafe {
                    setsockopt(
                        fd,
                        SOL_XDP,
                        opt,
                        &ring_size as *const u32 as *const std::ffi::c_void,
                        std::mem::size_of::<u32>() as u32,
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    unsafe { close(fd); }
                    return Err(err);
                }
            }
            let sxdp = SockaddrXdp {
                sxdp_family: AF_XDP as u16,
                sxdp_flags: XDP_ZEROCOPY | XDP_USE_NEED_WAKEUP,
                sxdp_ifindex: ifindex,
                sxdp_queue_id: queue_id,
                sxdp_shared_umem_fd: 0,
            };
            let rc_bind = unsafe {
                bind(
                    fd,
                    &sxdp as *const SockaddrXdp as *const std::ffi::c_void,
                    std::mem::size_of::<SockaddrXdp>() as u32,
                )
            };
            if rc_bind != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { close(fd); }
                return Err(err);
            }
            Ok(Self {
                fd,
                ifindex,
                queue_id,
                zero_copy_bound: true,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, queue_id, umem, ring_size);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "AF_XDP XDP_ZEROCOPY requires Linux kernel >= 5.10 with native XDP NIC driver",
            ))
        }
    }
}

impl Drop for AfXdpZeroCopySocket {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.fd >= 0 {
            extern "C" {
                fn close(fd: i32) -> i32;
            }
            unsafe {
                close(self.fd);
            }
        }
    }
}

/// Portable ring-buffer geometry helper shared by `AfXdpTransport` and cross-platform unit tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpRingGeometry {
    pub size: u32,
    pub mask: u32,
}

impl XdpRingGeometry {
    pub fn new(ring_size: u32) -> std::io::Result<Self> {
        if ring_size == 0 || !ring_size.is_power_of_two() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "AF_XDP ring_size must be a non-zero power of two",
            ));
        }
        Ok(Self {
            size: ring_size,
            mask: ring_size - 1,
        })
    }

    #[inline(always)]
    pub fn free_slots(self, producer: u32, consumer: u32) -> u32 {
        self.size.saturating_sub(producer.wrapping_sub(consumer))
    }

    #[inline(always)]
    pub fn available_items(self, producer: u32, consumer: u32) -> u32 {
        producer.wrapping_sub(consumer)
    }

    /// Compute exact kernel `mmap` lengths for `(fill, comp, rx, tx)` rings from `XdpMmapOffsets`.
    pub fn mmap_lengths(self, off: &XdpMmapOffsets) -> (usize, usize, usize, usize) {
        let n = self.size as usize;
        let fr_len = off.fr.desc as usize + n * std::mem::size_of::<u64>();
        let cr_len = off.cr.desc as usize + n * std::mem::size_of::<u64>();
        let rx_len = off.rx.desc as usize + n * std::mem::size_of::<XdpDesc>();
        let tx_len = off.tx.desc as usize + n * std::mem::size_of::<XdpDesc>();
        (fr_len, cr_len, rx_len, tx_len)
    }
}

#[cfg(target_os = "linux")]
struct MappedXdpRing {
    base: *mut u8,
    map_len: usize,
    off: XdpRingOffset,
    geom: XdpRingGeometry,
    cached_prod: u32,
    cached_cons: u32,
}

#[cfg(target_os = "linux")]
impl MappedXdpRing {
    unsafe fn map(
        fd: i32,
        map_len: usize,
        pgoff: i64,
        off: XdpRingOffset,
        geom: XdpRingGeometry,
    ) -> std::io::Result<Self> {
        const PROT_READ: i32 = 0x1;
        const PROT_WRITE: i32 = 0x2;
        const MAP_SHARED: i32 = 0x1;
        const MAP_POPULATE: i32 = 0x8000;
        extern "C" {
            fn mmap(
                addr: *mut std::ffi::c_void,
                length: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut std::ffi::c_void;
        }
        let raw = mmap(
            std::ptr::null_mut(),
            map_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_POPULATE,
            fd,
            pgoff,
        );
        if raw == (!0usize as *mut std::ffi::c_void) || raw.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let base = raw as *mut u8;
        let prod = (*(base.add(off.producer as usize) as *const AtomicU32)).load(Ordering::Relaxed);
        let cons = (*(base.add(off.consumer as usize) as *const AtomicU32)).load(Ordering::Relaxed);
        Ok(Self {
            base,
            map_len,
            off,
            geom,
            cached_prod: prod,
            cached_cons: cons,
        })
    }

    #[inline(always)]
    unsafe fn producer_atomic(&self) -> &AtomicU32 {
        &*(self.base.add(self.off.producer as usize) as *const AtomicU32)
    }

    #[inline(always)]
    unsafe fn consumer_atomic(&self) -> &AtomicU32 {
        &*(self.base.add(self.off.consumer as usize) as *const AtomicU32)
    }

    #[inline(always)]
    unsafe fn flags_atomic(&self) -> &AtomicU32 {
        &*(self.base.add(self.off.flags as usize) as *const AtomicU32)
    }

    #[inline(always)]
    unsafe fn needs_wakeup(&self) -> bool {
        (self.flags_atomic().load(Ordering::Acquire) & XDP_RING_NEED_WAKEUP) != 0
    }

    #[inline(always)]
    unsafe fn u64_ring_ptr(&self) -> *mut u64 {
        self.base.add(self.off.desc as usize) as *mut u64
    }

    #[inline(always)]
    unsafe fn desc_ring_ptr(&self) -> *mut XdpDesc {
        self.base.add(self.off.desc as usize) as *mut XdpDesc
    }
}

#[cfg(target_os = "linux")]
impl Drop for MappedXdpRing {
    fn drop(&mut self) {
        extern "C" {
            fn munmap(addr: *mut std::ffi::c_void, length: usize) -> i32;
        }
        if !self.base.is_null() && self.map_len > 0 {
            unsafe {
                munmap(self.base as *mut std::ffi::c_void, self.map_len);
            }
        }
    }
}

/// Phase 4: Complete Linux `AF_XDP` 4-Ring (`FILL`, `COMP`, `RX`, `TX`) Zero-Copy Transport
/// implementing [`WireTransport`] with zero heap allocations on RX/TX bursts.
pub struct AfXdpTransport {
    // Kernel mmap rings declared BEFORE `umem` so Drop unmaps all 4 rings prior to freeing UMEM!
    #[cfg(target_os = "linux")]
    fill_ring: MappedXdpRing,
    #[cfg(target_os = "linux")]
    comp_ring: MappedXdpRing,
    #[cfg(target_os = "linux")]
    rx_ring: MappedXdpRing,
    #[cfg(target_os = "linux")]
    tx_ring: MappedXdpRing,
    pub umem: AfXdpUmem,
    pub fd: i32,
    pub ifindex: u32,
    pub queue_id: u32,
    pub zero_copy_bound: bool,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

unsafe impl Send for AfXdpTransport {}

impl AfXdpTransport {
    /// Open `AF_XDP`, register UMEM, configure & `mmap` all 4 rings (`FILL`/`COMP`/`RX`/`TX`),
    /// bind to `(ifindex, queue_id)` (preferring `XDP_ZEROCOPY` with optional `XDP_COPY` fallback),
    /// and pre-populate the `FILL` ring for immediate zero-copy RX.
    pub fn open(
        ifindex: u32,
        queue_id: u32,
        umem_cfg: AfXdpUmemConfig,
        ring_size: u32,
        allow_copy_fallback: bool,
    ) -> std::io::Result<Self> {
        let geom = XdpRingGeometry::new(ring_size)?;
        let mut umem = AfXdpUmem::allocate(umem_cfg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::OutOfMemory, e))?;

        #[cfg(target_os = "linux")]
        {
            extern "C" {
                fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
                fn setsockopt(
                    fd: i32,
                    level: i32,
                    optname: i32,
                    optval: *const std::ffi::c_void,
                    optlen: u32,
                ) -> i32;
                fn getsockopt(
                    fd: i32,
                    level: i32,
                    optname: i32,
                    optval: *mut std::ffi::c_void,
                    optlen: *mut u32,
                ) -> i32;
                fn bind(fd: i32, addr: *const std::ffi::c_void, addrlen: u32) -> i32;
                fn close(fd: i32) -> i32;
            }
            const SOCK_RAW: i32 = 3;
            let fd = unsafe { socket(AF_XDP, SOCK_RAW, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }

            let reg = XdpUmemReg {
                addr: umem.arena.as_slice().as_ptr() as u64,
                len: umem.arena.as_slice().len() as u64,
                chunk_size: umem.config.frame_size,
                headroom: umem.config.headroom,
                flags: 0,
                tx_metadata_len: 0,
            };
            if unsafe {
                setsockopt(
                    fd,
                    SOL_XDP,
                    XDP_UMEM_REG,
                    &reg as *const XdpUmemReg as *const std::ffi::c_void,
                    std::mem::size_of::<XdpUmemReg>() as u32,
                )
            } != 0
            {
                let err = std::io::Error::last_os_error();
                unsafe { close(fd); }
                return Err(err);
            }

            for opt in [
                XDP_UMEM_FILL_RING,
                XDP_UMEM_COMPLETION_RING,
                XDP_RX_RING,
                XDP_TX_RING,
            ] {
                if unsafe {
                    setsockopt(
                        fd,
                        SOL_XDP,
                        opt,
                        &ring_size as *const u32 as *const std::ffi::c_void,
                        std::mem::size_of::<u32>() as u32,
                    )
                } != 0
                {
                    let err = std::io::Error::last_os_error();
                    unsafe { close(fd); }
                    return Err(err);
                }
            }

            let mut offsets = XdpMmapOffsets::default();
            let mut optlen = std::mem::size_of::<XdpMmapOffsets>() as u32;
            if unsafe {
                getsockopt(
                    fd,
                    SOL_XDP,
                    XDP_MMAP_OFFSETS,
                    &mut offsets as *mut XdpMmapOffsets as *mut std::ffi::c_void,
                    &mut optlen,
                )
            } != 0
            {
                let err = std::io::Error::last_os_error();
                unsafe { close(fd); }
                return Err(err);
            }

            let (fr_len, cr_len, rx_len, tx_len) = geom.mmap_lengths(&offsets);
            let mut fill_ring =
                match unsafe { MappedXdpRing::map(fd, fr_len, XDP_UMEM_PGOFF_FILL_RING, offsets.fr, geom) } {
                    Ok(r) => r,
                    Err(e) => {
                        unsafe { close(fd); }
                        return Err(e);
                    }
                };
            let comp_ring = match unsafe {
                MappedXdpRing::map(fd, cr_len, XDP_UMEM_PGOFF_COMPLETION_RING, offsets.cr, geom)
            } {
                Ok(r) => r,
                Err(e) => {
                    unsafe { close(fd); }
                    return Err(e);
                }
            };
            let rx_ring = match unsafe { MappedXdpRing::map(fd, rx_len, XDP_PGOFF_RX_RING, offsets.rx, geom) } {
                Ok(r) => r,
                Err(e) => {
                    unsafe { close(fd); }
                    return Err(e);
                }
            };
            let tx_ring = match unsafe { MappedXdpRing::map(fd, tx_len, XDP_PGOFF_TX_RING, offsets.tx, geom) } {
                Ok(r) => r,
                Err(e) => {
                    unsafe { close(fd); }
                    return Err(e);
                }
            };

            let mut zero_copy_bound = true;
            let mut sxdp = SockaddrXdp {
                sxdp_family: AF_XDP as u16,
                sxdp_flags: XDP_ZEROCOPY | XDP_USE_NEED_WAKEUP,
                sxdp_ifindex: ifindex,
                sxdp_queue_id: queue_id,
                sxdp_shared_umem_fd: 0,
            };
            let rc_zc = unsafe {
                bind(
                    fd,
                    &sxdp as *const SockaddrXdp as *const std::ffi::c_void,
                    std::mem::size_of::<SockaddrXdp>() as u32,
                )
            };
            if rc_zc != 0 {
                if !allow_copy_fallback {
                    let err = std::io::Error::last_os_error();
                    unsafe { close(fd); }
                    return Err(err);
                }
                zero_copy_bound = false;
                sxdp.sxdp_flags = XDP_COPY | XDP_USE_NEED_WAKEUP;
                if unsafe {
                    bind(
                        fd,
                        &sxdp as *const SockaddrXdp as *const std::ffi::c_void,
                        std::mem::size_of::<SockaddrXdp>() as u32,
                    )
                } != 0
                {
                    let err = std::io::Error::last_os_error();
                    unsafe { close(fd); }
                    return Err(err);
                }
            }

            // Pre-populate FILL ring with half the UMEM frames so NIC RX can DMA immediately
            let initial_fill = (ring_size / 2).min(umem.config.num_frames / 2);
            let mut prod = fill_ring.cached_prod;
            let mut pushed = 0u32;
            while pushed < initial_fill {
                let Some(addr) = umem.alloc_frame_addr() else {
                    break;
                };
                unsafe {
                    fill_ring
                        .u64_ring_ptr()
                        .add((prod & geom.mask) as usize)
                        .write(addr);
                }
                prod = prod.wrapping_add(1);
                pushed += 1;
            }
            fill_ring.cached_prod = prod;
            unsafe {
                fill_ring.producer_atomic().store(prod, Ordering::Release);
            }

            Ok(Self {
                umem,
                fd,
                ifindex,
                queue_id,
                zero_copy_bound,
                rx_packets: 0,
                tx_packets: 0,
                fill_ring,
                comp_ring,
                rx_ring,
                tx_ring,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, queue_id, &mut umem, geom, allow_copy_fallback);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "AfXdpTransport requires Linux kernel >= 5.10 with AF_XDP support",
            ))
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn reclaim_tx_completions(&mut self) -> usize {
        unsafe {
            let prod = self.comp_ring.producer_atomic().load(Ordering::Acquire);
            let mut cons = self.comp_ring.cached_cons;
            let avail = self.comp_ring.geom.available_items(prod, cons);
            if avail == 0 {
                return 0;
            }
            let ptr = self.comp_ring.u64_ring_ptr();
            for _ in 0..avail {
                let addr = ptr.add((cons & self.comp_ring.geom.mask) as usize).read();
                self.umem.free_frame_addr(addr);
                cons = cons.wrapping_add(1);
            }
            self.comp_ring.cached_cons = cons;
            self.comp_ring.consumer_atomic().store(cons, Ordering::Release);
            avail as usize
        }
    }
}

impl WireTransport for AfXdpTransport {
    fn transport_name(&self) -> &'static str {
        if self.zero_copy_bound {
            "af_xdp_zero_copy"
        } else {
            "af_xdp_copy"
        }
    }

    #[inline]
    fn poll_rx_burst<F: FnMut(&[u8], u64)>(&mut self, max_burst: usize, mut on_frame: F) -> usize {
        #[cfg(target_os = "linux")]
        {
            const MSG_DONTWAIT: i32 = 0x40;
            extern "C" {
                fn recvfrom(
                    fd: i32,
                    buf: *mut std::ffi::c_void,
                    len: usize,
                    flags: i32,
                    addr: *mut std::ffi::c_void,
                    addrlen: *mut u32,
                ) -> isize;
            }
            unsafe {
                let prod = self.rx_ring.producer_atomic().load(Ordering::Acquire);
                let mut cons = self.rx_ring.cached_cons;
                let avail = self.rx_ring.geom.available_items(prod, cons) as usize;
                let n = avail.min(max_burst);
                if n == 0 {
                    if self.fill_ring.needs_wakeup() {
                        let _ = recvfrom(
                            self.fd,
                            std::ptr::null_mut(),
                            0,
                            MSG_DONTWAIT,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                        );
                    }
                    return 0;
                }

                let mut refill_addrs = [0u64; 64];
                let mut refill_cnt = 0usize;
                let rx_ptr = self.rx_ring.desc_ring_ptr();
                let tsc = crate::env::HardwareTscClock::read_raw_ticks();
                for _ in 0..n {
                    let desc = rx_ptr.add((cons & self.rx_ring.geom.mask) as usize).read();
                    if let Some(slice) = self.umem.frame_slice(desc) {
                        on_frame(slice, tsc);
                    }
                    if refill_cnt < refill_addrs.len() {
                        refill_addrs[refill_cnt] = desc.addr;
                        refill_cnt += 1;
                    } else {
                        self.umem.free_frame_addr(desc.addr);
                    }
                    cons = cons.wrapping_add(1);
                }
                self.rx_ring.cached_cons = cons;
                self.rx_ring.consumer_atomic().store(cons, Ordering::Release);
                self.rx_packets += n as u64;

                // Push recycled UMEM frames straight back to FILL ring
                let fill_cons = self.fill_ring.consumer_atomic().load(Ordering::Acquire);
                let mut fill_prod = self.fill_ring.cached_prod;
                let fill_free = self.fill_ring.geom.free_slots(fill_prod, fill_cons) as usize;
                let to_push = refill_cnt.min(fill_free);
                let fr_ptr = self.fill_ring.u64_ring_ptr();
                for &addr in &refill_addrs[..to_push] {
                    fr_ptr.add((fill_prod & self.fill_ring.geom.mask) as usize).write(addr);
                    fill_prod = fill_prod.wrapping_add(1);
                }
                for &addr in &refill_addrs[to_push..refill_cnt] {
                    self.umem.free_frame_addr(addr);
                }
                if to_push > 0 {
                    self.fill_ring.cached_prod = fill_prod;
                    self.fill_ring.producer_atomic().store(fill_prod, Ordering::Release);
                }
                if self.fill_ring.needs_wakeup() {
                    let _ = recvfrom(
                        self.fd,
                        std::ptr::null_mut(),
                        0,
                        MSG_DONTWAIT,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
                n
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (max_burst, &mut on_frame);
            0
        }
    }

    #[inline]
    fn tx_frame_inline(&mut self, frame: &[u8]) -> Result<usize, &'static str> {
        let max_len = self.umem.config.frame_size.saturating_sub(self.umem.config.headroom) as usize;
        if frame.len() > max_len {
            return Err("frame exceeds AF_XDP UMEM frame_size");
        }
        #[cfg(target_os = "linux")]
        {
            const MSG_DONTWAIT: i32 = 0x40;
            extern "C" {
                fn sendto(
                    fd: i32,
                    buf: *const std::ffi::c_void,
                    len: usize,
                    flags: i32,
                    addr: *const std::ffi::c_void,
                    addrlen: u32,
                ) -> isize;
            }
            self.reclaim_tx_completions();
            let tx_cons = unsafe { self.tx_ring.consumer_atomic().load(Ordering::Acquire) };
            let tx_prod = self.tx_ring.cached_prod;
            if self.tx_ring.geom.free_slots(tx_prod, tx_cons) == 0 {
                return Err("AF_XDP TX ring full");
            }
            let addr = self.umem.alloc_frame_addr().ok_or("AF_XDP UMEM exhausted")?;
            let tx_addr = addr + (self.umem.config.headroom as u64);
            let dst = self
                .umem
                .frame_slice_mut(tx_addr, frame.len())
                .ok_or("AF_XDP UMEM slice out of bounds")?;
            dst.copy_from_slice(frame);

            unsafe {
                self.tx_ring
                    .desc_ring_ptr()
                    .add((tx_prod & self.tx_ring.geom.mask) as usize)
                    .write(XdpDesc {
                        addr: tx_addr,
                        len: frame.len() as u32,
                        options: 0,
                    });
                let next_prod = tx_prod.wrapping_add(1);
                self.tx_ring.cached_prod = next_prod;
                self.tx_ring.producer_atomic().store(next_prod, Ordering::Release);
                if self.tx_ring.needs_wakeup() {
                    let _ = sendto(
                        self.fd,
                        std::ptr::null(),
                        0,
                        MSG_DONTWAIT,
                        std::ptr::null(),
                        0,
                    );
                }
            }
            self.tx_packets += 1;
            Ok(frame.len())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = frame;
            Err("AF_XDP TX requires Linux")
        }
    }
}

impl Drop for AfXdpTransport {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.fd >= 0 {
            extern "C" {
                fn close(fd: i32) -> i32;
            }
            unsafe {
                close(self.fd);
            }
        }
    }
}
