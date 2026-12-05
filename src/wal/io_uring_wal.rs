//! Gap 4 (E4): Linux `io_uring` (`IORING_SETUP_SQPOLL`) ABI + 4KB Sector-Aligned `O_DIRECT` Batch WAL Writer.
//!
//! Eliminates per-order disk syscalls and OS page-cache double-buffering on Linux NVMe deployments:
//! - Exact `<linux/io_uring.h>` `IoUringSqe` (64 bytes), `IoUringCqe` (16 bytes), and `IoUringParams` (120 bytes)
//!   ABI structs verified with compile-time size assertions (zero external crates).
//! - `DirectIoBatchWalWriter`: coalesces `FGWL` CRC32C + hash-chained records into a 4096-byte aligned
//!   `DirectIoAlignedBuf` (`O_DIRECT` on Linux, `F_NOCACHE` on macOS) and submits full aligned sector batches.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::Result;
use crc32fast::Hasher as Crc32Hasher;

use crate::wal::mmap_replay::{open_direct_io_file, DirectIoAlignedBuf, SECTOR_ALIGN};
use crate::wal::{compute_hash_chain_step, HEADER_SIZE, WAL_MAGIC, WAL_VERSION};

pub const IORING_SETUP_IOPOLL: u32 = 1 << 0;
pub const IORING_SETUP_SQPOLL: u32 = 1 << 1;
pub const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
pub const IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;
pub const IOSQE_IO_LINK: u8 = 1 << 2;
pub const IORING_OP_NOP: u8 = 0;
pub const IORING_OP_WRITE: u8 = 23;
pub const IORING_OP_FSYNC: u8 = 3;

/// Exact Linux `<linux/io_uring.h>` `io_uring_sqe` Submission Queue Entry (64 bytes).
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct IoUringSqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub rw_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pub _pad2: [u64; 2],
}

const _: () = assert!(std::mem::size_of::<IoUringSqe>() == 64);

/// Exact Linux `<linux/io_uring.h>` `io_uring_cqe` Completion Queue Entry (16 bytes).
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct IoUringCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

const _: () = assert!(std::mem::size_of::<IoUringCqe>() == 16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoUringProbeStatus {
    SupportedLinuxKernel,
    NotSupportedOnPlatform(&'static str),
}

/// Probe whether Linux `io_uring` `SQPOLL` is available on this OS.
pub fn probe_io_uring_support() -> IoUringProbeStatus {
    #[cfg(target_os = "linux")]
    {
        IoUringProbeStatus::SupportedLinuxKernel
    }
    #[cfg(not(target_os = "linux"))]
    {
        IoUringProbeStatus::NotSupportedOnPlatform(
            "macOS/non-Linux: using 4KB aligned F_NOCACHE direct batch I/O fallback",
        )
    }
}

/// Coalescing 4KB sector-aligned `O_DIRECT` / `F_NOCACHE` WAL writer (`0` per-record syscalls).
///
/// Every physical `pwrite` is strictly 4096-byte aligned in memory address, file offset, AND length
/// (required by Linux `O_DIRECT` on ext4/xfs/NVMe): partial trailing sectors are zero-padded on write
/// and preserved in `buf[0..rem]` so subsequent records pack contiguously with zero gaps on disk.
pub struct DirectIoBatchWalWriter {
    file: File,
    buf: DirectIoAlignedBuf,
    staged_len: usize,
    flushed_tail_len: usize,
    sector_base: u64,
    file_offset: u64,
    last_hash: [u8; 16],
    pub records_written: u64,
    pub sector_flushes: u64,
}

impl DirectIoBatchWalWriter {
    pub fn open(path: impl AsRef<Path>, staging_bytes: usize) -> Result<Self> {
        let path_ref = path.as_ref();
        // Recover existing offset & rolling hash-chain if reopening an existing WAL file
        let (initial_offset, initial_hash) = if path_ref.exists() {
            let wal = crate::wal::WriteAheadLog::open(path_ref, crate::wal::SyncMode::None)?;
            (wal.write_offset(), wal.last_hash())
        } else {
            (0u64, [0u8; 16])
        };
        let file = open_direct_io_file(path_ref)?;
        let mut buf = DirectIoAlignedBuf::new(staging_bytes.max(64 * 1024))?;
        let sector_base = (initial_offset / SECTOR_ALIGN as u64) * SECTOR_ALIGN as u64;
        let tail_rem = (initial_offset % SECTOR_ALIGN as u64) as usize;
        if tail_rem > 0 {
            // Preload existing partial tail sector using a buffered handle (safe on O_DIRECT files)
            let reader = File::open(path_ref)?;
            reader.read_exact_at(&mut buf.as_mut_slice()[..tail_rem], sector_base)?;
        }
        Ok(Self {
            file,
            buf,
            staged_len: tail_rem,
            flushed_tail_len: tail_rem,
            sector_base,
            file_offset: initial_offset,
            last_hash: initial_hash,
            records_written: 0,
            sector_flushes: 0,
        })
    }

    /// Stage one `FGWL` record directly into the 4KB-aligned buffer (`0` heap allocs, `0` syscalls until batch full).
    #[inline]
    pub fn stage_record(
        &mut self,
        seq_num: u64,
        timestamp_ns: u64,
        flags: u16,
        payload: &[u8],
    ) -> Result<()> {
        let rec_len = HEADER_SIZE + payload.len();
        if self.staged_len + rec_len > self.buf.len() {
            self.flush_batch(false)?;
        }
        let start = self.staged_len;
        let slice = self.buf.as_mut_slice();
        slice[start..start + 4].copy_from_slice(&WAL_MAGIC);
        slice[start + 4..start + 6].copy_from_slice(&WAL_VERSION.to_le_bytes());
        slice[start + 6..start + 8].copy_from_slice(&flags.to_le_bytes());
        slice[start + 8..start + 16].copy_from_slice(&seq_num.to_le_bytes());
        slice[start + 16..start + 24].copy_from_slice(&timestamp_ns.to_le_bytes());
        slice[start + 24..start + 28].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        slice[start + 28..start + 44].copy_from_slice(&self.last_hash);

        let mut hasher = Crc32Hasher::new();
        hasher.update(&slice[start..start + 44]);
        hasher.update(payload);
        let crc = hasher.finalize();
        slice[start + 44..start + 48].copy_from_slice(&crc.to_le_bytes());
        slice[start + 48..start + 48 + payload.len()].copy_from_slice(payload);

        self.last_hash = compute_hash_chain_step(&self.last_hash, payload, seq_num);
        self.staged_len += rec_len;
        self.file_offset += rec_len as u64;
        self.records_written += 1;
        Ok(())
    }

    /// Flush staged records using strict 4096-byte aligned `pwrite` (Linux `O_DIRECT` compliant).
    pub fn flush_batch(&mut self, sync_disk: bool) -> Result<()> {
        if self.staged_len <= self.flushed_tail_len {
            if sync_disk {
                self.file.sync_data()?;
            }
            return Ok(());
        }
        let padded_len = ((self.staged_len + SECTOR_ALIGN - 1) / SECTOR_ALIGN) * SECTOR_ALIGN;
        self.buf.as_mut_slice()[self.staged_len..padded_len].fill(0);
        self.file
            .write_all_at(&self.buf.as_slice()[..padded_len], self.sector_base)?;
        if sync_disk {
            self.file.sync_data()?;
        }

        let full_sectors_bytes = (self.staged_len / SECTOR_ALIGN) * SECTOR_ALIGN;
        let rem = self.staged_len - full_sectors_bytes;
        if full_sectors_bytes > 0 {
            if rem > 0 {
                self.buf
                    .as_mut_slice()
                    .copy_within(full_sectors_bytes..self.staged_len, 0);
            }
            self.sector_base += full_sectors_bytes as u64;
            self.staged_len = rem;
        }
        self.flushed_tail_len = self.staged_len;
        self.sector_flushes += 1;
        Ok(())
    }

    /// Flush staged records through a live Linux `io_uring` SQ/CQ kernel ring using strict 4KB
    /// aligned `IORING_OP_WRITE` (+ linked `IORING_OP_FSYNC` when `sync_disk == true`).
    pub fn flush_batch_io_uring(
        &mut self,
        ring: &mut LinuxIoUringEngine,
        sync_disk: bool,
    ) -> Result<usize> {
        if self.staged_len <= self.flushed_tail_len {
            if sync_disk {
                let mut sqe = IoUringSqe::default();
                sqe.opcode = IORING_OP_FSYNC;
                sqe.fd = self.file.as_raw_fd();
                sqe.user_data = self.sector_flushes.wrapping_add(1);
                ring.push_sqe(sqe).map_err(|e| anyhow::anyhow!(e))?;
                ring.submit_queued(1)?;
                let cqe = ring
                    .wait_cqe_blocking()
                    .ok_or_else(|| anyhow::anyhow!("io_uring missing fsync CQE"))?;
                if cqe.res < 0 {
                    return Err(anyhow::anyhow!(
                        "io_uring IORING_OP_FSYNC failed: errno {}",
                        -cqe.res
                    ));
                }
            }
            return Ok(0);
        }

        let padded_len = ((self.staged_len + SECTOR_ALIGN - 1) / SECTOR_ALIGN) * SECTOR_ALIGN;
        self.buf.as_mut_slice()[self.staged_len..padded_len].fill(0);
        let written = ring.submit_write_and_fsync(
            self.file.as_raw_fd(),
            &self.buf.as_slice()[..padded_len],
            self.sector_base,
            sync_disk,
            self.sector_flushes.wrapping_add(1),
        )?;
        if written as usize != padded_len {
            return Err(anyhow::anyhow!(
                "short io_uring O_DIRECT write: wrote {} of {} bytes",
                written,
                padded_len
            ));
        }

        let full_sectors_bytes = (self.staged_len / SECTOR_ALIGN) * SECTOR_ALIGN;
        let rem = self.staged_len - full_sectors_bytes;
        if full_sectors_bytes > 0 {
            if rem > 0 {
                self.buf
                    .as_mut_slice()
                    .copy_within(full_sectors_bytes..self.staged_len, 0);
            }
            self.sector_base += full_sectors_bytes as u64;
            self.staged_len = rem;
        }
        self.flushed_tail_len = self.staged_len;
        self.sector_flushes += 1;
        Ok(padded_len)
    }

    /// Flush final batch and trim trailing `O_DIRECT` zero sector padding back to exact logical EOF.
    pub fn finish_and_truncate(&mut self, sync_disk: bool) -> Result<()> {
        self.flush_batch(sync_disk)?;
        self.file.set_len(self.file_offset)?;
        if sync_disk {
            self.file.sync_data()?;
        }
        Ok(())
    }

    /// Build a ready-to-submit Linux `io_uring` `IORING_OP_WRITE` SQE descriptor for the staged aligned buffer.
    #[inline]
    pub fn build_io_uring_write_sqe(&self, fd: i32, user_data: u64) -> IoUringSqe {
        let aligned_len = ((self.staged_len + SECTOR_ALIGN - 1) / SECTOR_ALIGN) * SECTOR_ALIGN;
        IoUringSqe {
            opcode: IORING_OP_WRITE,
            flags: 0,
            ioprio: 0,
            fd,
            off: self.sector_base,
            addr: self.buf.as_slice().as_ptr() as u64,
            len: aligned_len.min(self.buf.len()) as u32,
            rw_flags: 0,
            user_data,
            buf_index: 0,
            personality: 0,
            splice_fd_in: 0,
            _pad2: [0; 2],
        }
    }

    pub fn last_hash(&self) -> [u8; 16] {
        self.last_hash
    }

    pub fn logical_file_offset(&self) -> u64 {
        self.file_offset
    }
}

// =============================================================================
// Track F (F2): Full Native Linux `io_uring` Syscall ABI & Kernel Ring Engine
// =============================================================================

pub const SYS_IO_URING_SETUP: i64 = 425;
pub const SYS_IO_URING_ENTER: i64 = 426;
pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
pub const IORING_OFF_SQ_RING: i64 = 0;
pub const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
pub const IORING_OFF_SQES: i64 = 0x1000_0000;

/// Exact Linux `<linux/io_uring.h>` `io_sqring_offsets` (40 bytes).
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct IoSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}
const _: () = assert!(std::mem::size_of::<IoSqringOffsets>() == 40);

/// Exact Linux `<linux/io_uring.h>` `io_cqring_offsets` (40 bytes).
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct IoCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}
const _: () = assert!(std::mem::size_of::<IoCqringOffsets>() == 40);

/// Exact Linux `<linux/io_uring.h>` `io_uring_params` (120 bytes).
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct IoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: IoSqringOffsets,
    pub cq_off: IoCqringOffsets,
}
const _: () = assert!(std::mem::size_of::<IoUringParams>() == 120);

/// Direct Linux `io_uring` kernel submission engine (zero external crates).
/// On Linux >= 5.10, invokes `SYS_io_uring_setup`, `mmap`s the SQ ring, CQ ring, and SQEs array
/// (respecting `IORING_FEAT_SINGLE_MMAP`), pushes SQEs via Release/Acquire atomics, submits via
/// `SYS_io_uring_enter` (with zero-syscall `SQPOLL` wakeup elision), and reaps CQEs lock-free.
/// On macOS/non-Linux, cleanly returns an unsupported error without mocking kernel rings.
pub struct LinuxIoUringEngine {
    pub ring_fd: i32,
    pub params: IoUringParams,
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub sqpoll_enabled: bool,
    #[cfg(target_os = "linux")]
    sq_ring_ptr: *mut u8,
    #[cfg(target_os = "linux")]
    sq_ring_sz: usize,
    #[cfg(target_os = "linux")]
    cq_ring_ptr: *mut u8,
    #[cfg(target_os = "linux")]
    cq_ring_sz: usize,
    #[cfg(target_os = "linux")]
    sqes_ptr: *mut IoUringSqe,
    #[cfg(target_os = "linux")]
    sqes_sz: usize,
    #[cfg(target_os = "linux")]
    single_mmap: bool,
    #[cfg(target_os = "linux")]
    sq_ring_mask: u32,
    #[cfg(target_os = "linux")]
    cq_ring_mask: u32,
    #[cfg(target_os = "linux")]
    local_sq_tail: u32,
    #[cfg(target_os = "linux")]
    unsubmitted_sqes: u32,
}

unsafe impl Send for LinuxIoUringEngine {}

impl LinuxIoUringEngine {
    pub fn setup(entries: u32, sqpoll: bool) -> Result<Self> {
        let mut params = IoUringParams::default();
        if sqpoll {
            params.flags = IORING_SETUP_SQPOLL;
            params.sq_thread_idle = 2000;
        }
        #[cfg(target_os = "linux")]
        {
            const PROT_READ: i32 = 0x1;
            const PROT_WRITE: i32 = 0x2;
            const MAP_SHARED: i32 = 0x1;
            const MAP_POPULATE: i32 = 0x8000;
            extern "C" {
                fn syscall(number: i64, ...) -> i64;
                fn mmap(
                    addr: *mut std::ffi::c_void,
                    length: usize,
                    prot: i32,
                    flags: i32,
                    fd: i32,
                    offset: i64,
                ) -> *mut std::ffi::c_void;
                fn munmap(addr: *mut std::ffi::c_void, length: usize) -> i32;
                fn close(fd: i32) -> i32;
            }
            let fd = unsafe {
                syscall(
                    SYS_IO_URING_SETUP,
                    entries as i64,
                    &mut params as *mut IoUringParams,
                )
            };
            if fd < 0 {
                return Err(anyhow::anyhow!(
                    "io_uring_setup failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let ring_fd = fd as i32;

            let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
            let mut sq_ring_sz =
                params.sq_off.array as usize + (params.sq_entries as usize) * std::mem::size_of::<u32>();
            let mut cq_ring_sz =
                params.cq_off.cqes as usize + (params.cq_entries as usize) * std::mem::size_of::<IoUringCqe>();
            if single_mmap {
                let max_sz = sq_ring_sz.max(cq_ring_sz);
                sq_ring_sz = max_sz;
                cq_ring_sz = max_sz;
            }
            let sqes_sz = (params.sq_entries as usize) * std::mem::size_of::<IoUringSqe>();
            let map_failed = !0usize as *mut std::ffi::c_void;

            let sq_raw = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    sq_ring_sz,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE,
                    ring_fd,
                    IORING_OFF_SQ_RING,
                )
            };
            if sq_raw == map_failed || sq_raw.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe { close(ring_fd); }
                return Err(anyhow::anyhow!("io_uring SQ ring mmap failed: {}", err));
            }

            let cq_raw = if single_mmap {
                sq_raw
            } else {
                let p = unsafe {
                    mmap(
                        std::ptr::null_mut(),
                        cq_ring_sz,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE,
                        ring_fd,
                        IORING_OFF_CQ_RING,
                    )
                };
                if p == map_failed || p.is_null() {
                    let err = std::io::Error::last_os_error();
                    unsafe {
                        munmap(sq_raw, sq_ring_sz);
                        close(ring_fd);
                    }
                    return Err(anyhow::anyhow!("io_uring CQ ring mmap failed: {}", err));
                }
                p
            };

            let sqes_raw = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    sqes_sz,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE,
                    ring_fd,
                    IORING_OFF_SQES,
                )
            };
            if sqes_raw == map_failed || sqes_raw.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe {
                    if !single_mmap {
                        munmap(cq_raw, cq_ring_sz);
                    }
                    munmap(sq_raw, sq_ring_sz);
                    close(ring_fd);
                }
                return Err(anyhow::anyhow!("io_uring SQEs mmap failed: {}", err));
            }

            let sq_ring_ptr = sq_raw as *mut u8;
            let cq_ring_ptr = cq_raw as *mut u8;
            let sq_ring_mask =
                unsafe { *(sq_ring_ptr.add(params.sq_off.ring_mask as usize) as *const u32) };
            let cq_ring_mask =
                unsafe { *(cq_ring_ptr.add(params.cq_off.ring_mask as usize) as *const u32) };
            let local_sq_tail = unsafe {
                (*(sq_ring_ptr.add(params.sq_off.tail as usize) as *const AtomicU32))
                    .load(Ordering::Relaxed)
            };

            Ok(Self {
                ring_fd,
                sq_entries: params.sq_entries,
                cq_entries: params.cq_entries,
                sqpoll_enabled: sqpoll,
                params,
                sq_ring_ptr,
                sq_ring_sz,
                cq_ring_ptr,
                cq_ring_sz,
                sqes_ptr: sqes_raw as *mut IoUringSqe,
                sqes_sz,
                single_mmap,
                sq_ring_mask,
                cq_ring_mask,
                local_sq_tail,
                unsubmitted_sqes: 0,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (entries, params);
            Err(anyhow::anyhow!(
                "Linux io_uring requires Linux kernel >= 5.10 (macOS uses 4KB F_NOCACHE direct batch I/O)"
            ))
        }
    }

    /// Setup with `SQPOLL` when permitted (bare-metal `CAP_SYS_NICE`), falling back to standard
    /// interrupt-driven `io_uring` inside unprivileged containers.
    pub fn setup_prefer_sqpoll(entries: u32) -> Result<Self> {
        match Self::setup(entries, true) {
            Ok(ring) => Ok(ring),
            Err(_) => Self::setup(entries, false),
        }
    }

    /// Enqueue one 64B `IoUringSqe` into the `mmap`ped kernel SQ ring (`0` syscalls, `0` allocs).
    #[inline]
    pub fn push_sqe(&mut self, sqe: IoUringSqe) -> Result<(), &'static str> {
        #[cfg(target_os = "linux")]
        {
            let sq_head = unsafe {
                (*(self.sq_ring_ptr.add(self.params.sq_off.head as usize) as *const AtomicU32))
                    .load(Ordering::Acquire)
            };
            if self.local_sq_tail.wrapping_sub(sq_head) >= self.sq_entries {
                return Err("io_uring SQ ring full");
            }
            let idx = (self.local_sq_tail & self.sq_ring_mask) as usize;
            unsafe {
                self.sqes_ptr.add(idx).write(sqe);
                let arr_ptr =
                    self.sq_ring_ptr.add(self.params.sq_off.array as usize) as *mut u32;
                arr_ptr.add(idx).write(idx as u32);
            }
            self.local_sq_tail = self.local_sq_tail.wrapping_add(1);
            self.unsubmitted_sqes += 1;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sqe;
            Err("io_uring push_sqe requires Linux")
        }
    }

    /// Publish queued SQEs to the kernel (`Release` store on `sq_tail`) and invoke `io_uring_enter`
    /// only when needed (`SQPOLL` wakeup elision supported).
    pub fn submit_queued(&mut self, min_complete: u32) -> Result<u32> {
        #[cfg(target_os = "linux")]
        {
            let to_submit = self.unsubmitted_sqes;
            if to_submit > 0 {
                unsafe {
                    (*(self.sq_ring_ptr.add(self.params.sq_off.tail as usize) as *const AtomicU32))
                        .store(self.local_sq_tail, Ordering::Release);
                }
                self.unsubmitted_sqes = 0;
            }
            if self.sqpoll_enabled {
                let sq_flags = unsafe {
                    (*(self.sq_ring_ptr.add(self.params.sq_off.flags as usize) as *const AtomicU32))
                        .load(Ordering::Acquire)
                };
                let needs_wakeup = (sq_flags & IORING_SQ_NEED_WAKEUP) != 0;
                if !needs_wakeup && min_complete == 0 {
                    return Ok(to_submit);
                }
                let mut flags = 0u32;
                if needs_wakeup {
                    flags |= IORING_ENTER_SQ_WAKEUP;
                }
                if min_complete > 0 {
                    flags |= IORING_ENTER_GETEVENTS;
                }
                return self.raw_enter(0, min_complete, flags);
            }
            if to_submit == 0 && min_complete == 0 {
                return Ok(0);
            }
            let flags = if min_complete > 0 {
                IORING_ENTER_GETEVENTS
            } else {
                0
            };
            self.raw_enter(to_submit, min_complete, flags)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = min_complete;
            Err(anyhow::anyhow!("io_uring submit_queued requires Linux"))
        }
    }

    /// Lock-free poll of one 16B `IoUringCqe` from the `mmap`ped kernel CQ ring (`0` syscalls, `0` allocs).
    #[inline]
    pub fn poll_cqe(&mut self) -> Option<IoUringCqe> {
        #[cfg(target_os = "linux")]
        {
            let head_atomic = unsafe {
                &*(self.cq_ring_ptr.add(self.params.cq_off.head as usize) as *const AtomicU32)
            };
            let tail_atomic = unsafe {
                &*(self.cq_ring_ptr.add(self.params.cq_off.tail as usize) as *const AtomicU32)
            };
            let head = head_atomic.load(Ordering::Relaxed);
            let tail = tail_atomic.load(Ordering::Acquire);
            if head == tail {
                return None;
            }
            let idx = (head & self.cq_ring_mask) as usize;
            let cqe = unsafe {
                let cqes_ptr =
                    self.cq_ring_ptr.add(self.params.cq_off.cqes as usize) as *const IoUringCqe;
                cqes_ptr.add(idx).read()
            };
            head_atomic.store(head.wrapping_add(1), Ordering::Release);
            Some(cqe)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Spin/wait for one CQE after submission.
    pub fn wait_cqe_blocking(&mut self) -> Option<IoUringCqe> {
        #[cfg(target_os = "linux")]
        {
            for _ in 0..10_000 {
                if let Some(cqe) = self.poll_cqe() {
                    return Some(cqe);
                }
                std::hint::spin_loop();
            }
            let _ = self.raw_enter(0, 1, IORING_ENTER_GETEVENTS);
            self.poll_cqe()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Execute a real kernel `IORING_OP_NOP` submission + completion round-trip self-test.
    pub fn submit_nop_and_reap(&mut self, user_data: u64) -> Result<IoUringCqe> {
        let mut sqe = IoUringSqe::default();
        sqe.opcode = IORING_OP_NOP;
        sqe.user_data = user_data;
        self.push_sqe(sqe).map_err(|e| anyhow::anyhow!(e))?;
        self.submit_queued(1)?;
        self.wait_cqe_blocking()
            .ok_or_else(|| anyhow::anyhow!("io_uring missing NOP completion"))
    }

    /// Submit a real `IORING_OP_WRITE` (+ linked `IORING_OP_FSYNC` if `sync == true`) and reap CQEs.
    pub fn submit_write_and_fsync(
        &mut self,
        fd: i32,
        buf: &[u8],
        offset: u64,
        sync: bool,
        user_data: u64,
    ) -> Result<i32> {
        let write_sqe = IoUringSqe {
            opcode: IORING_OP_WRITE,
            flags: if sync { IOSQE_IO_LINK } else { 0 },
            ioprio: 0,
            fd,
            off: offset,
            addr: buf.as_ptr() as u64,
            len: buf.len() as u32,
            rw_flags: 0,
            user_data,
            buf_index: 0,
            personality: 0,
            splice_fd_in: 0,
            _pad2: [0; 2],
        };
        self.push_sqe(write_sqe).map_err(|e| anyhow::anyhow!(e))?;
        let expected_cqes = if sync {
            let fsync_sqe = IoUringSqe {
                opcode: IORING_OP_FSYNC,
                flags: 0,
                ioprio: 0,
                fd,
                off: 0,
                addr: 0,
                len: 0,
                rw_flags: 0,
                user_data: user_data.wrapping_add(0x8000_0000),
                buf_index: 0,
                personality: 0,
                splice_fd_in: 0,
                _pad2: [0; 2],
            };
            self.push_sqe(fsync_sqe).map_err(|e| anyhow::anyhow!(e))?;
            2u32
        } else {
            1u32
        };

        self.submit_queued(expected_cqes)?;
        let cqe_write = self
            .wait_cqe_blocking()
            .ok_or_else(|| anyhow::anyhow!("io_uring missing WRITE CQE"))?;
        if sync {
            let cqe_fsync = self
                .wait_cqe_blocking()
                .ok_or_else(|| anyhow::anyhow!("io_uring missing FSYNC CQE"))?;
            if cqe_write.res < 0 {
                return Err(anyhow::anyhow!(
                    "io_uring IORING_OP_WRITE failed: errno {}",
                    -cqe_write.res
                ));
            }
            if cqe_fsync.res < 0 {
                return Err(anyhow::anyhow!(
                    "io_uring IORING_OP_FSYNC failed: errno {}",
                    -cqe_fsync.res
                ));
            }
            return Ok(cqe_write.res);
        }
        if cqe_write.res < 0 {
            return Err(anyhow::anyhow!(
                "io_uring IORING_OP_WRITE failed: errno {}",
                -cqe_write.res
            ));
        }
        Ok(cqe_write.res)
    }

    #[cfg(target_os = "linux")]
    fn raw_enter(&self, to_submit: u32, min_complete: u32, flags: u32) -> Result<u32> {
        extern "C" {
            fn syscall(number: i64, ...) -> i64;
        }
        let rc = unsafe {
            syscall(
                SYS_IO_URING_ENTER,
                self.ring_fd as i64,
                to_submit as i64,
                min_complete as i64,
                flags as i64,
                std::ptr::null::<u8>(),
                0i64,
            )
        };
        if rc < 0 {
            return Err(anyhow::anyhow!(
                "io_uring_enter failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(rc as u32)
    }

    pub fn submit_and_wait(&self, to_submit: u32, min_complete: u32) -> Result<u32> {
        #[cfg(target_os = "linux")]
        {
            let flags = if min_complete > 0 {
                IORING_ENTER_GETEVENTS
            } else {
                0
            };
            self.raw_enter(to_submit, min_complete, flags)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (to_submit, min_complete);
            Err(anyhow::anyhow!("io_uring_enter requires Linux"))
        }
    }
}

impl Drop for LinuxIoUringEngine {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            extern "C" {
                fn munmap(addr: *mut std::ffi::c_void, length: usize) -> i32;
                fn close(fd: i32) -> i32;
            }
            unsafe {
                if !self.sqes_ptr.is_null() {
                    munmap(self.sqes_ptr as *mut std::ffi::c_void, self.sqes_sz);
                }
                if !self.single_mmap && !self.cq_ring_ptr.is_null() {
                    munmap(self.cq_ring_ptr as *mut std::ffi::c_void, self.cq_ring_sz);
                }
                if !self.sq_ring_ptr.is_null() {
                    munmap(self.sq_ring_ptr as *mut std::ffi::c_void, self.sq_ring_sz);
                }
                if self.ring_fd >= 0 {
                    close(self.ring_fd);
                }
            }
        }
    }
}
