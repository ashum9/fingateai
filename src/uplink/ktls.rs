//! Phase D7 / Phase 4: Linux Kernel TLS (`kTLS` / `SOL_TLS`) Zero-Copy Socket Offload &
//! RFC 5869 / RFC 8446 TLS 1.3 HKDF-SHA256 Key Schedule (Zero External Crates).
//!
//! Offloads symmetric TLS 1.3 AES-128-GCM / AES-256-GCM encryption directly into the Linux
//! kernel / SmartNIC via `setsockopt(SOL_TCP, TCP_ULP, "tls")` + `setsockopt(SOL_TLS, TLS_TX/TLS_RX, ...)`,
//! deriving exact kernel `salt` + `iv` + `key` + `rec_seq` from TLS 1.3 traffic secrets using
//! FinGate's own hardware-accelerated `attestation::hmac_sha256`.
//!
//! On non-Linux hosts (e.g. macOS development), reports `NotSupportedOnPlatform` cleanly.

use crate::attestation::hmac_sha256;

pub const SOL_TCP: i32 = 6;
pub const TCP_ULP: i32 = 31;
pub const SOL_TLS: i32 = 282;
pub const TLS_TX: i32 = 1;
pub const TLS_RX: i32 = 2;

pub const TLS_1_3_VERSION: u16 = 0x0304;
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;

/// Exact Linux `<linux/tls.h>` `tls12_crypto_info_aes_gcm_128` ABI struct (40 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct TlsCryptoInfoAesGcm128 {
    pub version: u16,     // TLS_1_3_VERSION (0x0304)
    pub cipher_type: u16, // TLS_CIPHER_AES_GCM_128 (51)
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

const _: () = assert!(std::mem::size_of::<TlsCryptoInfoAesGcm128>() == 40);

/// Exact Linux `<linux/tls.h>` `tls12_crypto_info_aes_gcm_256` ABI struct (56 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct TlsCryptoInfoAesGcm256 {
    pub version: u16,     // TLS_1_3_VERSION (0x0304)
    pub cipher_type: u16, // TLS_CIPHER_AES_GCM_256 (52)
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

const _: () = assert!(std::mem::size_of::<TlsCryptoInfoAesGcm256>() == 56);

// =============================================================================
// RFC 5869 HKDF-SHA256 & RFC 8446 Section 7.1 TLS 1.3 Key Schedule (0 heap allocs)
// =============================================================================

/// RFC 5869 `HKDF-Extract(salt, IKM) -> PRK` powered by FinGate's hardware-accelerated `hmac_sha256`.
#[inline]
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// RFC 5869 `HKDF-Expand(PRK, info, L)` writing directly into `out` (`0 B` heap allocs).
pub fn hkdf_expand_sha256(
    prk: &[u8; 32],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    if out.len() > 255 * 32 {
        return Err("HKDF-Expand output length exceeds 255*HashLen");
    }
    if info.len() > 220 {
        return Err("HKDF-Expand info exceeds stack limit (220 bytes)");
    }
    let mut t_prev = [0u8; 32];
    let mut buf = [0u8; 32 + 220 + 1];
    let mut written = 0usize;
    let mut counter = 1u8;

    while written < out.len() {
        let mut pos = 0usize;
        if counter > 1 {
            buf[0..32].copy_from_slice(&t_prev);
            pos = 32;
        }
        buf[pos..pos + info.len()].copy_from_slice(info);
        pos += info.len();
        buf[pos] = counter;
        pos += 1;

        t_prev = hmac_sha256(prk, &buf[..pos]);
        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&t_prev[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// RFC 8446 Section 7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)` (`0 B` heap allocs).
pub fn tls13_hkdf_expand_label(
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    if out.len() > u16::MAX as usize {
        return Err("TLS 1.3 HKDF label output exceeds u16::MAX");
    }
    let full_label_len = 6usize + label.len();
    if full_label_len > 255 || context.len() > 255 {
        return Err("TLS 1.3 HKDF label/context too long");
    }
    let total_info_len = 2 + 1 + full_label_len + 1 + context.len();
    if total_info_len > 220 {
        return Err("TLS 1.3 HkdfLabel exceeds 220-byte stack buffer");
    }

    let mut hkdf_label = [0u8; 220];
    let len_be = (out.len() as u16).to_be_bytes();
    let mut pos = 0usize;
    hkdf_label[pos..pos + 2].copy_from_slice(&len_be);
    pos += 2;
    hkdf_label[pos] = full_label_len as u8;
    pos += 1;
    hkdf_label[pos..pos + 6].copy_from_slice(b"tls13 ");
    pos += 6;
    hkdf_label[pos..pos + label.len()].copy_from_slice(label);
    pos += label.len();
    hkdf_label[pos] = context.len() as u8;
    pos += 1;
    hkdf_label[pos..pos + context.len()].copy_from_slice(context);
    pos += context.len();

    hkdf_expand_sha256(secret, &hkdf_label[..pos], out)
}

/// Derive a Linux kernel `<linux/tls.h>` `TlsCryptoInfoAesGcm128` directly from a 32-byte
/// TLS 1.3 traffic secret (RFC 8446 Section 7.3: 16B `key` + 12B `iv` split as 4B `salt` || 8B `iv`).
pub fn derive_ktls_aes128_gcm_info(
    traffic_secret: &[u8; 32],
    initial_rec_seq: u64,
) -> TlsCryptoInfoAesGcm128 {
    let mut key = [0u8; 16];
    let mut full_iv = [0u8; 12];
    tls13_hkdf_expand_label(traffic_secret, b"key", b"", &mut key)
        .expect("static TLS 1.3 key label fits buffer");
    tls13_hkdf_expand_label(traffic_secret, b"iv", b"", &mut full_iv)
        .expect("static TLS 1.3 iv label fits buffer");

    let mut salt = [0u8; 4];
    let mut iv = [0u8; 8];
    salt.copy_from_slice(&full_iv[0..4]);
    iv.copy_from_slice(&full_iv[4..12]);

    TlsCryptoInfoAesGcm128 {
        version: TLS_1_3_VERSION,
        cipher_type: TLS_CIPHER_AES_GCM_128,
        iv,
        key,
        salt,
        rec_seq: initial_rec_seq.to_be_bytes(),
    }
}

/// Derive a Linux kernel `<linux/tls.h>` `TlsCryptoInfoAesGcm256` directly from a 32-byte
/// TLS 1.3 traffic secret (32B `key` + 12B `iv` split as 4B `salt` || 8B `iv`).
pub fn derive_ktls_aes256_gcm_info(
    traffic_secret: &[u8; 32],
    initial_rec_seq: u64,
) -> TlsCryptoInfoAesGcm256 {
    let mut key = [0u8; 32];
    let mut full_iv = [0u8; 12];
    tls13_hkdf_expand_label(traffic_secret, b"key", b"", &mut key)
        .expect("static TLS 1.3 key label fits buffer");
    tls13_hkdf_expand_label(traffic_secret, b"iv", b"", &mut full_iv)
        .expect("static TLS 1.3 iv label fits buffer");

    let mut salt = [0u8; 4];
    let mut iv = [0u8; 8];
    salt.copy_from_slice(&full_iv[0..4]);
    iv.copy_from_slice(&full_iv[4..12]);

    TlsCryptoInfoAesGcm256 {
        version: TLS_1_3_VERSION,
        cipher_type: TLS_CIPHER_AES_GCM_256,
        iv,
        key,
        salt,
        rec_seq: initial_rec_seq.to_be_bytes(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsOffloadStatus {
    /// Linux kernel `tls` ULP successfully attached to socket fd.
    EnabledKernelOffload,
    /// Platform does not support Linux `SOL_TLS` kTLS offload (e.g., macOS).
    NotSupportedOnPlatform(&'static str),
    /// Linux kernel rejected `setsockopt` (e.g. `CONFIG_TLS` / `modprobe tls` not loaded).
    KernelError(i32),
}

/// Attempt to attach the Linux `tls` Upper-Layer Protocol (`TCP_ULP`) to an open TCP socket `fd`.
pub fn try_enable_ktls_ulp(fd: i32) -> KtlsOffloadStatus {
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn setsockopt(
                socket: i32,
                level: i32,
                name: i32,
                value: *const std::ffi::c_void,
                option_len: u32,
            ) -> i32;
        }
        let ulp = b"tls\0";
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_TCP,
                TCP_ULP,
                ulp.as_ptr() as *const std::ffi::c_void,
                ulp.len() as u32,
            )
        };
        if rc == 0 {
            KtlsOffloadStatus::EnabledKernelOffload
        } else {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            KtlsOffloadStatus::KernelError(err)
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        KtlsOffloadStatus::NotSupportedOnPlatform(
            "Linux kTLS (SOL_TLS) requires Linux kernel >= 4.17 with CONFIG_TLS=y",
        )
    }
}

/// Install negotiated TLS 1.3 AES-128-GCM TX & RX keys into the kernel socket via `SOL_TLS`.
pub fn install_ktls_aes128_keys(
    fd: i32,
    tx_info: &TlsCryptoInfoAesGcm128,
    rx_info: &TlsCryptoInfoAesGcm128,
) -> KtlsOffloadStatus {
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn setsockopt(
                socket: i32,
                level: i32,
                name: i32,
                value: *const std::ffi::c_void,
                option_len: u32,
            ) -> i32;
        }
        let sz = std::mem::size_of::<TlsCryptoInfoAesGcm128>() as u32;
        let rc_tx = unsafe {
            setsockopt(
                fd,
                SOL_TLS,
                TLS_TX,
                tx_info as *const TlsCryptoInfoAesGcm128 as *const std::ffi::c_void,
                sz,
            )
        };
        if rc_tx != 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            return KtlsOffloadStatus::KernelError(err);
        }
        let rc_rx = unsafe {
            setsockopt(
                fd,
                SOL_TLS,
                TLS_RX,
                rx_info as *const TlsCryptoInfoAesGcm128 as *const std::ffi::c_void,
                sz,
            )
        };
        if rc_rx != 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            return KtlsOffloadStatus::KernelError(err);
        }
        KtlsOffloadStatus::EnabledKernelOffload
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, tx_info, rx_info);
        KtlsOffloadStatus::NotSupportedOnPlatform(
            "Linux kTLS (SOL_TLS) requires Linux kernel >= 4.17 with CONFIG_TLS=y",
        )
    }
}

/// Install negotiated TLS 1.3 AES-256-GCM TX & RX keys into the kernel socket via `SOL_TLS`.
pub fn install_ktls_aes256_keys(
    fd: i32,
    tx_info: &TlsCryptoInfoAesGcm256,
    rx_info: &TlsCryptoInfoAesGcm256,
) -> KtlsOffloadStatus {
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn setsockopt(
                socket: i32,
                level: i32,
                name: i32,
                value: *const std::ffi::c_void,
                option_len: u32,
            ) -> i32;
        }
        let sz = std::mem::size_of::<TlsCryptoInfoAesGcm256>() as u32;
        let rc_tx = unsafe {
            setsockopt(
                fd,
                SOL_TLS,
                TLS_TX,
                tx_info as *const TlsCryptoInfoAesGcm256 as *const std::ffi::c_void,
                sz,
            )
        };
        if rc_tx != 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            return KtlsOffloadStatus::KernelError(err);
        }
        let rc_rx = unsafe {
            setsockopt(
                fd,
                SOL_TLS,
                TLS_RX,
                rx_info as *const TlsCryptoInfoAesGcm256 as *const std::ffi::c_void,
                sz,
            )
        };
        if rc_rx != 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            return KtlsOffloadStatus::KernelError(err);
        }
        KtlsOffloadStatus::EnabledKernelOffload
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, tx_info, rx_info);
        KtlsOffloadStatus::NotSupportedOnPlatform(
            "Linux kTLS (SOL_TLS) requires Linux kernel >= 4.17 with CONFIG_TLS=y",
        )
    }
}

/// Full end-to-end TLS 1.3 AES-128-GCM kernel offload setup: attaches `TCP_ULP="tls"`,
/// derives client/server `key`/`salt`/`iv` via RFC 8446 HKDF-SHA256, and installs `TLS_TX` + `TLS_RX`.
pub fn configure_ktls_aes128_from_tls13_secrets(
    fd: i32,
    client_app_secret: &[u8; 32],
    server_app_secret: &[u8; 32],
    is_client: bool,
    tx_rec_seq: u64,
    rx_rec_seq: u64,
) -> KtlsOffloadStatus {
    let ulp = try_enable_ktls_ulp(fd);
    if ulp != KtlsOffloadStatus::EnabledKernelOffload {
        return ulp;
    }
    let (tx_secret, rx_secret) = if is_client {
        (client_app_secret, server_app_secret)
    } else {
        (server_app_secret, client_app_secret)
    };
    let tx_info = derive_ktls_aes128_gcm_info(tx_secret, tx_rec_seq);
    let rx_info = derive_ktls_aes128_gcm_info(rx_secret, rx_rec_seq);
    install_ktls_aes128_keys(fd, &tx_info, &rx_info)
}
