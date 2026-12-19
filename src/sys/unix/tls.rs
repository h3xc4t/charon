//! Linux and FreeBSD direction-specific kTLS probing, configuration and typed
//! ancillary records (`TLS_SET_RECORD_TYPE`, `TLS_GET_RECORD_TYPE`,
//! `TLS_GET_RECORD`).
//!
//! ABI constants and layouts are verified against `/usr/include/linux/tls.h`
//! (Linux) and `sys/sys/ktls.h`, `sys/netinet/tcp.h`,
//! `sys/opencrypto/cryptodev.h` (FreeBSD 15.1).

use core::ptr::null_mut;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::io::Errno;

#[cfg(feature = "crypto")]
use crate::crypto::{AeadAlgorithm, TlsTrafficKey};
#[cfg(feature = "crypto")]
use crate::error::{Error, ErrorKind};
use crate::graph::KernelTls;
use crate::net::TlsContentType;
#[cfg(feature = "crypto")]
use crate::net::TlsDirection;
use crate::sys::{RawBuf, Ready};

/// Linux `<linux/tls.h>` socket option constants and layouts.
#[cfg(target_os = "linux")]
mod abi {
    pub(super) const CMSG_LEVEL: libc::c_int = libc::SOL_TLS;
    pub(super) const CMSG_SET_TYPE: libc::c_int = 1; // TLS_SET_RECORD_TYPE
    pub(super) const CMSG_GET_TYPE: libc::c_int = 2; // TLS_GET_RECORD_TYPE
    pub(super) const RX_DATA_LEN: u32 = 1;

    pub(super) const TLS_TX: libc::c_int = 1;
    pub(super) const TLS_RX: libc::c_int = 2;

    #[cfg(feature = "crypto")]
    pub(super) const TLS_1_3_VERSION: u16 = 0x0304;
    #[cfg(feature = "crypto")]
    pub(super) const TLS_CIPHER_AES_GCM_128: u16 = 51;
    #[cfg(feature = "crypto")]
    pub(super) const TLS_CIPHER_AES_GCM_256: u16 = 52;
    #[cfg(feature = "crypto")]
    pub(super) const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

    #[cfg(feature = "crypto")]
    #[repr(C)]
    pub(super) struct TlsCryptoInfo {
        pub(super) version: u16,
        pub(super) cipher_type: u16,
    }

    #[cfg(feature = "crypto")]
    #[repr(C)]
    pub(super) struct Tls12CryptoInfoAesGcm128 {
        pub(super) info: TlsCryptoInfo,
        pub(super) iv: [u8; 8],
        pub(super) key: [u8; 16],
        pub(super) salt: [u8; 4],
        pub(super) rec_seq: [u8; 8],
    }

    #[cfg(feature = "crypto")]
    #[repr(C)]
    pub(super) struct Tls12CryptoInfoAesGcm256 {
        pub(super) info: TlsCryptoInfo,
        pub(super) iv: [u8; 8],
        pub(super) key: [u8; 32],
        pub(super) salt: [u8; 4],
        pub(super) rec_seq: [u8; 8],
    }

    #[cfg(feature = "crypto")]
    #[repr(C)]
    pub(super) struct Tls12CryptoInfoChaCha20Poly1305 {
        pub(super) info: TlsCryptoInfo,
        pub(super) iv: [u8; 12],
        pub(super) key: [u8; 32],
        pub(super) rec_seq: [u8; 8],
    }

    #[cfg(feature = "crypto")]
    const _: () = {
        assert!(size_of::<TlsCryptoInfo>() == 4);
        assert!(size_of::<Tls12CryptoInfoAesGcm128>() == 40);
        assert!(size_of::<Tls12CryptoInfoAesGcm256>() == 56);
        assert!(size_of::<Tls12CryptoInfoChaCha20Poly1305>() == 56);
    };
}

/// FreeBSD `<sys/ktls.h>`, `<netinet/tcp.h>` and `<sys/opencrypto/cryptodev.h>`
/// constants and layouts (FreeBSD 15.1).
#[cfg(target_os = "freebsd")]
mod abi {
    pub(super) const CMSG_LEVEL: libc::c_int = libc::IPPROTO_TCP;
    pub(super) const CMSG_SET_TYPE: libc::c_int = 1; // TLS_SET_RECORD_TYPE
    pub(super) const CMSG_GET_TYPE: libc::c_int = 2; // TLS_GET_RECORD
    pub(super) const RX_DATA_LEN: u32 = 6; // sizeof(struct tls_get_record)

    #[cfg(feature = "crypto")]
    pub(super) const TCP_TXTLS_ENABLE: libc::c_int = 39;
    pub(super) const TCP_TXTLS_MODE: libc::c_int = 40;
    #[cfg(feature = "crypto")]
    pub(super) const TCP_RXTLS_ENABLE: libc::c_int = 41;
    pub(super) const TCP_RXTLS_MODE: libc::c_int = 42;
    pub(super) const TCP_TLS_MODE_NONE: libc::c_int = 0;

    #[cfg(feature = "crypto")]
    pub(super) const TLS_MAJOR_VER_ONE: u8 = 3;
    #[cfg(feature = "crypto")]
    pub(super) const TLS_MINOR_VER_THREE: u8 = 4;
    #[cfg(feature = "crypto")]
    pub(super) const CRYPTO_AES_NIST_GCM_16: libc::c_int = 25;
    #[cfg(feature = "crypto")]
    pub(super) const CRYPTO_CHACHA20_POLY1305: libc::c_int = 41;

    /// Matches `struct tls_get_record` in FreeBSD `<sys/ktls.h>` (unpacked:
    /// 3 `u8` fields, 1 padding byte, 1 big-endian `u16`).
    #[repr(C)]
    #[expect(
        clippy::struct_field_names,
        reason = "matches FreeBSD <sys/ktls.h> struct tls_get_record field names"
    )]
    pub(super) struct TlsGetRecord {
        pub(super) tls_type: u8,
        pub(super) tls_vmajor: u8,
        pub(super) tls_vminor: u8,
        pub(super) tls_length: u16,
    }

    #[cfg(feature = "crypto")]
    #[repr(C)]
    pub(super) struct TlsEnable {
        pub(super) cipher_key: *const u8,
        pub(super) iv: *const u8,
        pub(super) auth_key: *const u8,
        pub(super) cipher_algorithm: libc::c_int,
        pub(super) cipher_key_len: libc::c_int,
        pub(super) iv_len: libc::c_int,
        pub(super) auth_algorithm: libc::c_int,
        pub(super) auth_key_len: libc::c_int,
        pub(super) flags: libc::c_int,
        pub(super) tls_vmajor: u8,
        pub(super) tls_vminor: u8,
        pub(super) rec_seq: [u8; 8],
    }

    const _: () = {
        assert!(size_of::<TlsGetRecord>() == 6);
        assert!(core::mem::offset_of!(TlsGetRecord, tls_type) == 0);
        assert!(core::mem::offset_of!(TlsGetRecord, tls_length) == 4);
    };
}

// SAFETY: these libc macros operate on small integer constants only.
const HEADER_LEN: u32 = unsafe { libc::CMSG_LEN(0) };
// SAFETY: CMSG_LEN(1) for the 1-byte TLS_SET_RECORD_TYPE payload.
const TX_CMSG_LEN: u32 = unsafe { libc::CMSG_LEN(1) };
// SAFETY: CMSG_SPACE(1) for the aligned TX control record.
const TX_CMSG_SPACE: u32 = unsafe { libc::CMSG_SPACE(1) };
// SAFETY: CMSG_SPACE(RX_DATA_LEN) for one RX TLS record-type control record.
const RX_CMSG_SPACE: u32 = unsafe { libc::CMSG_SPACE(abi::RX_DATA_LEN) };
// SAFETY: CMSG_SPACE(1) - CMSG_LEN(0) yields the platform's cmsg alignment.
const CONTROL_ALIGN: usize = crate::num::usize_from(unsafe { libc::CMSG_SPACE(1) } - HEADER_LEN);
const HEADER: usize = crate::num::usize_from(HEADER_LEN);
const TX_BYTES: usize = crate::num::usize_from(TX_CMSG_SPACE);
const RX_BYTES: usize = crate::num::usize_from(RX_CMSG_SPACE);
const LENGTH_OFFSET: usize = core::mem::offset_of!(libc::cmsghdr, cmsg_len);
const LEVEL_OFFSET: usize = core::mem::offset_of!(libc::cmsghdr, cmsg_level);
const KIND_OFFSET: usize = core::mem::offset_of!(libc::cmsghdr, cmsg_type);
// SAFETY: cmsghdr contains only integer fields.
const EMPTY_CMSG: libc::cmsghdr = unsafe { core::mem::zeroed() };
const LENGTH_BYTES: usize = size_of_val(&EMPTY_CMSG.cmsg_len);

const _: () = {
    assert!(matches!(LENGTH_BYTES, 4 | 8) && CONTROL_ALIGN.is_power_of_two());
    assert!(TX_CMSG_LEN < 256 && TX_CMSG_SPACE < 256 && RX_CMSG_SPACE < 256);
    assert!(LENGTH_OFFSET + LENGTH_BYTES <= HEADER);
    assert!(LEVEL_OFFSET + size_of::<libc::c_int>() <= HEADER);
    assert!(KIND_OFFSET + size_of::<libc::c_int>() <= HEADER);
    assert!(HEADER >= size_of::<libc::cmsghdr>());
};

/// Aligned control buffer carrying one `TLS_SET_RECORD_TYPE` record.
#[repr(C)]
pub(crate) struct TxControl {
    alignment: [usize; 0],
    header: libc::cmsghdr,
    padding: [u8; HEADER.saturating_sub(size_of::<libc::cmsghdr>())],
    data: [u8; TX_BYTES.saturating_sub(HEADER)],
}

const _: () = {
    assert!(core::mem::offset_of!(TxControl, header) == 0);
    assert!(core::mem::offset_of!(TxControl, data) == HEADER);
    assert!(align_of::<TxControl>() >= CONTROL_ALIGN);
    assert!(size_of::<TxControl>() >= TX_BYTES);
};

impl TxControl {
    /// Builds a typed `TLS_SET_RECORD_TYPE` ancillary record for `content_type`.
    pub(crate) fn new(content_type: TlsContentType) -> Self {
        // SAFETY: cmsghdr contains only integer fields, including ABI padding.
        let mut header: libc::cmsghdr = unsafe { core::mem::zeroed() };
        header.cmsg_len = u16::try_from(TX_CMSG_LEN).unwrap_or_default().into();
        header.cmsg_level = abi::CMSG_LEVEL;
        header.cmsg_type = abi::CMSG_SET_TYPE;
        let mut data = [0_u8; TX_BYTES.saturating_sub(HEADER)];
        if let Some(first) = data.first_mut() {
            *first = content_type.as_byte();
        }
        Self {
            alignment: [],
            header,
            padding: [0; HEADER.saturating_sub(size_of::<libc::cmsghdr>())],
            data,
        }
    }
}

/// Aligned control buffer sized for one `TLS_GET_RECORD_TYPE` (Linux) or
/// `TLS_GET_RECORD` (FreeBSD) ancillary record.
#[repr(C)]
pub(crate) struct RxControlBuffer {
    alignment: [usize; 0],
    bytes: [u8; RX_BYTES],
}

impl RxControlBuffer {
    pub(crate) const fn zeroed() -> Self {
        Self { alignment: [], bytes: [0; RX_BYTES] }
    }
}

/// Decoded kTLS RX control metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodedTlsControl {
    /// Complete record type decoded from the kernel's ancillary record.
    RecordType(TlsContentType),
    /// No TLS record-type ancillary record was attached and control data was
    /// not truncated (treated as application data on Linux when absent).
    Absent,
    /// Control data was truncated or carried an invalid record-type record.
    Malformed,
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..)?.first_chunk().copied()
}

fn record_size(bytes: &[u8]) -> Option<usize> {
    if LENGTH_BYTES == 4 {
        Some(crate::num::usize_from(u32::from_ne_bytes(field(bytes, LENGTH_OFFSET)?)))
    } else {
        usize::try_from(u64::from_ne_bytes(field(bytes, LENGTH_OFFSET)?)).ok()
    }
}

/// Decodes a single kTLS RX ancillary record buffer using validated integer
/// offsets and bounds (AGENTS §10).
pub(crate) fn decode_rx_control(mut bytes: &[u8], truncated: bool) -> DecodedTlsControl {
    if truncated {
        return DecodedTlsControl::Malformed;
    }
    let mut found = None;
    while !bytes.is_empty() {
        let Some(len) = record_size(bytes) else {
            return DecodedTlsControl::Malformed;
        };
        let Some((data, next)) = crate::sys::control::extent(bytes, HEADER, len, CONTROL_ALIGN)
        else {
            return DecodedTlsControl::Malformed;
        };
        let (Some(level_bytes), Some(kind_bytes)) =
            (field::<4>(bytes, LEVEL_OFFSET), field::<4>(bytes, KIND_OFFSET))
        else {
            return DecodedTlsControl::Malformed;
        };
        let level = i32::from_ne_bytes(level_bytes);
        let kind = i32::from_ne_bytes(kind_bytes);
        if level == abi::CMSG_LEVEL && kind == abi::CMSG_GET_TYPE {
            let expected = crate::num::usize_from(abi::RX_DATA_LEN);
            if data.len() != expected {
                return DecodedTlsControl::Malformed;
            }
            let Some(&type_byte) = data.first() else {
                return DecodedTlsControl::Malformed;
            };
            let Some(content_type) = TlsContentType::from_byte(type_byte) else {
                return DecodedTlsControl::Malformed;
            };
            if found.is_none() {
                found = Some(content_type);
            }
        }
        bytes = bytes.get(next..).unwrap_or_default();
    }
    found.map_or(DecodedTlsControl::Absent, DecodedTlsControl::RecordType)
}

/// Probes independent TX and RX kTLS state on a single descriptor without side
/// effects. Non-TCP descriptors or sockets without kTLS return
/// [`KernelTls::Off`].
///
/// Linux `do_tls_getsockopt_conf` accepts `optlen == sizeof(struct tls_crypto_info)`
/// (4 bytes) for any configured cipher and returns only `{ version, cipher_type }`,
/// never copying key material out of the kernel.
#[cfg(target_os = "linux")]
pub(crate) fn probe_descriptor_tls(fd: BorrowedFd<'_>) -> KernelTls {
    fn has_dir(fd: BorrowedFd<'_>, optname: libc::c_int) -> bool {
        let mut header = [0_u8; 4];
        let mut len = 4_u32;
        // SAFETY: `fd` is open; `header` is writable for `len` (4) bytes matching
        // `sizeof(struct tls_crypto_info)`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                abi::CMSG_LEVEL,
                optname,
                header.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        rc == 0 && len == 4
    }
    KernelTls::from_directions(has_dir(fd, abi::TLS_TX), has_dir(fd, abi::TLS_RX))
}

/// Probes independent TX and RX kTLS state on a FreeBSD TCP socket via
/// `TCP_TXTLS_MODE` and `TCP_RXTLS_MODE`.
#[cfg(target_os = "freebsd")]
pub(crate) fn probe_descriptor_tls(fd: BorrowedFd<'_>) -> KernelTls {
    fn has_dir(fd: BorrowedFd<'_>, optname: libc::c_int) -> bool {
        let mut mode: libc::c_int = abi::TCP_TLS_MODE_NONE;
        let mut len = u32::try_from(size_of::<libc::c_int>()).unwrap_or(4);
        // SAFETY: `fd` is open; `mode` is a writable `c_int`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                optname,
                (&raw mut mode).cast(),
                &raw mut len,
            )
        };
        rc == 0 && mode != abi::TCP_TLS_MODE_NONE
    }
    KernelTls::from_directions(has_dir(fd, abi::TCP_TXTLS_MODE), has_dir(fd, abi::TCP_RXTLS_MODE))
}

/// Probes whether FreeBSD kernel TLS is compiled in and enabled
/// (`kern.ipc.tls.enable != 0` and `TCP_TXTLS_MODE` recognised on a TCP socket).
#[cfg(all(target_os = "freebsd", not(miri)))]
pub(crate) fn freebsd_ktls_enabled() -> bool {
    let Ok(socket) = rustix::net::socket_with(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    ) else {
        return false;
    };
    let mut mode: libc::c_int = abi::TCP_TLS_MODE_NONE;
    let mut mode_len = u32::try_from(size_of::<libc::c_int>()).unwrap_or(4);
    // SAFETY: `socket` is open; `mode` is a writable `c_int`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            abi::TCP_TXTLS_MODE,
            (&raw mut mode).cast(),
            &raw mut mode_len,
        )
    };
    if rc != 0 {
        return false;
    }
    let name = c"kern.ipc.tls.enable";
    let mut enabled: u8 = 0;
    let mut len = size_of::<u8>();
    // SAFETY: `name` is a NUL-terminated C string; `enabled` is writable for `len` bytes.
    let sysctl_rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut enabled).cast(),
            &raw mut len,
            core::ptr::null(),
            0,
        )
    };
    sysctl_rc == 0 && enabled != 0
}

/// Configures TLS 1.3 kTLS for `direction` on a connected Linux TCP socket and
/// returns the refreshed [`KernelTls`] state.
#[cfg(all(target_os = "linux", feature = "crypto"))]
#[expect(
    clippy::too_many_lines,
    reason = "populates and zeroizes each cipher-specific Linux TLS 1.3 crypto_info struct"
)]
pub(crate) fn enable_ktls(
    fd: BorrowedFd<'_>,
    direction: TlsDirection,
    key: &TlsTrafficKey,
) -> Result<KernelTls, Error> {
    use zeroize::Zeroize as _;

    // Attach TCP_ULP "tls" if not already attached.
    let ulp = b"tls";
    let ulp_len = u32::try_from(ulp.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `fd` is open; `ulp` is 3 readable bytes.
    let ulp_rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_ULP,
            ulp.as_ptr().cast(),
            ulp_len,
        )
    };
    if ulp_rc != 0 {
        let errno = Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::INVAL);
        if errno != Errno::EXIST {
            return Err(errno.into());
        }
    }

    let optname = match direction {
        TlsDirection::Tx => abi::TLS_TX,
        TlsDirection::Rx => abi::TLS_RX,
    };
    let iv = key.iv();
    let rec_seq = key.initial_seq().to_be_bytes();
    let rc = match key.algorithm() {
        AeadAlgorithm::Aes128Gcm => {
            let mut info = abi::Tls12CryptoInfoAesGcm128 {
                info: abi::TlsCryptoInfo {
                    version: abi::TLS_1_3_VERSION,
                    cipher_type: abi::TLS_CIPHER_AES_GCM_128,
                },
                iv: [0; 8],
                key: [0; 16],
                salt: [0; 4],
                rec_seq,
            };
            info.salt.copy_from_slice(iv.get(..4).ok_or(Error::new(ErrorKind::InvalidInput))?);
            info.iv.copy_from_slice(iv.get(4..12).ok_or(Error::new(ErrorKind::InvalidInput))?);
            info.key.copy_from_slice(key.key_bytes());
            let len = u32::try_from(size_of_val(&info)).unwrap_or(0);
            // SAFETY: `info` matches `struct tls12_crypto_info_aes_gcm_128`.
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    abi::CMSG_LEVEL,
                    optname,
                    (&raw const info).cast(),
                    len,
                )
            };
            info.key.zeroize();
            info.iv.zeroize();
            info.salt.zeroize();
            rc
        }
        AeadAlgorithm::Aes256Gcm => {
            let mut info = abi::Tls12CryptoInfoAesGcm256 {
                info: abi::TlsCryptoInfo {
                    version: abi::TLS_1_3_VERSION,
                    cipher_type: abi::TLS_CIPHER_AES_GCM_256,
                },
                iv: [0; 8],
                key: [0; 32],
                salt: [0; 4],
                rec_seq,
            };
            info.salt.copy_from_slice(iv.get(..4).ok_or(Error::new(ErrorKind::InvalidInput))?);
            info.iv.copy_from_slice(iv.get(4..12).ok_or(Error::new(ErrorKind::InvalidInput))?);
            info.key.copy_from_slice(key.key_bytes());
            let len = u32::try_from(size_of_val(&info)).unwrap_or(0);
            // SAFETY: `info` matches `struct tls12_crypto_info_aes_gcm_256`.
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    abi::CMSG_LEVEL,
                    optname,
                    (&raw const info).cast(),
                    len,
                )
            };
            info.key.zeroize();
            info.iv.zeroize();
            info.salt.zeroize();
            rc
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let mut info = abi::Tls12CryptoInfoChaCha20Poly1305 {
                info: abi::TlsCryptoInfo {
                    version: abi::TLS_1_3_VERSION,
                    cipher_type: abi::TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: *iv,
                key: [0; 32],
                rec_seq,
            };
            info.key.copy_from_slice(key.key_bytes());
            let len = u32::try_from(size_of_val(&info)).unwrap_or(0);
            // SAFETY: `info` matches `struct tls12_crypto_info_chacha20_poly1305`.
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    abi::CMSG_LEVEL,
                    optname,
                    (&raw const info).cast(),
                    len,
                )
            };
            info.key.zeroize();
            info.iv.zeroize();
            rc
        }
        AeadAlgorithm::XChaCha20Poly1305
        | AeadAlgorithm::Aes128GcmSiv
        | AeadAlgorithm::Aes256GcmSiv => {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
    };
    if rc != 0 {
        let errno = Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::INVAL);
        return Err(errno.into());
    }
    Ok(probe_descriptor_tls(fd))
}

/// Configures TLS 1.3 kTLS for `direction` on a connected FreeBSD TCP socket
/// and returns the refreshed [`KernelTls`] state.
#[cfg(all(target_os = "freebsd", feature = "crypto"))]
pub(crate) fn enable_ktls(
    fd: BorrowedFd<'_>,
    direction: TlsDirection,
    key: &TlsTrafficKey,
) -> Result<KernelTls, Error> {
    let optname = match direction {
        TlsDirection::Tx => abi::TCP_TXTLS_ENABLE,
        TlsDirection::Rx => abi::TCP_RXTLS_ENABLE,
    };
    let cipher_algorithm = match key.algorithm() {
        AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => abi::CRYPTO_AES_NIST_GCM_16,
        AeadAlgorithm::ChaCha20Poly1305 => abi::CRYPTO_CHACHA20_POLY1305,
        AeadAlgorithm::XChaCha20Poly1305
        | AeadAlgorithm::Aes128GcmSiv
        | AeadAlgorithm::Aes256GcmSiv => {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
    };
    let key_bytes = key.key_bytes();
    let iv = key.iv();
    let cipher_key_len =
        libc::c_int::try_from(key_bytes.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let iv_len =
        libc::c_int::try_from(iv.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let enable = abi::TlsEnable {
        cipher_key: key_bytes.as_ptr(),
        iv: iv.as_ptr(),
        auth_key: core::ptr::null(),
        cipher_algorithm,
        cipher_key_len,
        iv_len,
        auth_algorithm: 0,
        auth_key_len: 0,
        flags: 0,
        tls_vmajor: abi::TLS_MAJOR_VER_ONE,
        tls_vminor: abi::TLS_MINOR_VER_THREE,
        rec_seq: key.initial_seq().to_be_bytes(),
    };
    let len = u32::try_from(size_of_val(&enable)).unwrap_or(0);
    // SAFETY: `enable` matches FreeBSD's `struct tls_enable`, and its key/IV
    // pointers remain valid for the duration of `setsockopt`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            optname,
            (&raw const enable).cast(),
            len,
        )
    };
    if rc != 0 {
        let errno = Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::INVAL);
        return Err(errno.into());
    }
    Ok(probe_descriptor_tls(fd))
}

/// Sends one TLS record payload over a kTLS TX socket using
/// `TLS_SET_RECORD_TYPE` ancillary data (nonblocking, `MSG_NOSIGNAL`).
pub(super) fn send(
    fd: BorrowedFd<'_>,
    buf: RawBuf,
    content_type: TlsContentType,
) -> Result<u32, Errno> {
    let mut iov =
        libc::iovec { iov_base: buf.ptr.as_ptr().cast(), iov_len: crate::num::usize_from(buf.len) };
    let mut control = TxControl::new(content_type);
    // SAFETY: msghdr contains only integer and raw pointer fields.
    let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
    header.msg_iov = &raw mut iov;
    header.msg_iovlen = 1;
    header.msg_control = core::ptr::from_mut(&mut control).cast();
    header.msg_controllen = u16::try_from(TX_BYTES).map_err(|_| Errno::INVAL)?.into();
    super::retry(|| {
        // SAFETY: The slot owns `buf` through the call; `iov` and `control`
        // live on the stack for the duration of `sendmsg`.
        super::counted(unsafe {
            libc::sendmsg(
                fd.as_raw_fd(),
                &raw const header,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        })
    })
    .and_then(|len| u32::try_from(len).map_err(|_| Errno::OVERFLOW))
}

/// Receives one TLS record over a kTLS RX socket and decodes its
/// `TLS_GET_RECORD_TYPE` (Linux) or `TLS_GET_RECORD` (FreeBSD) control record.
pub(super) fn receive(fd: BorrowedFd<'_>, buf: RawBuf) -> Result<Ready, Errno> {
    let mut iov =
        libc::iovec { iov_base: buf.ptr.as_ptr().cast(), iov_len: crate::num::usize_from(buf.len) };
    let mut control = RxControlBuffer::zeroed();
    // SAFETY: msghdr contains only integer and raw pointer fields.
    let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
    header.msg_name = null_mut();
    header.msg_namelen = 0;
    header.msg_iov = &raw mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control.bytes.as_mut_ptr().cast();
    let control_len = u16::try_from(RX_BYTES).map_err(|_| Errno::INVAL)?;
    let len = super::retry(|| {
        header.msg_controllen = control_len.into();
        header.msg_flags = 0;
        // SAFETY: The slot owns writable `buf` through the call; `iov` and
        // `control` are aligned stack storage for the duration of `recvmsg`.
        super::counted(unsafe {
            libc::recvmsg(fd.as_raw_fd(), &raw mut header, libc::MSG_DONTWAIT)
        })
    })?;
    let bytes = u32::try_from(len).unwrap_or(u32::MAX).min(buf.len);
    decode_received_ready(&header, &control, bytes)
}

pub(crate) fn decode_received_ready(
    header: &libc::msghdr,
    control: &RxControlBuffer,
    bytes: u32,
) -> Result<Ready, Errno> {
    if bytes == 0 {
        return Ok(Ready { bytes: 0, message: None, tls_record_type: None });
    }
    let reported = u16::try_from(header.msg_controllen).ok().map(usize::from);
    let truncated = header.msg_flags & libc::MSG_CTRUNC != 0;
    let decoded = reported
        .and_then(|n| control.bytes.get(..n))
        .map_or(DecodedTlsControl::Malformed, |data| decode_rx_control(data, truncated));
    let content_type = match decoded {
        DecodedTlsControl::RecordType(ct) => ct,
        #[cfg(target_os = "linux")]
        DecodedTlsControl::Absent => TlsContentType::ApplicationData,
        #[cfg(target_os = "freebsd")]
        DecodedTlsControl::Absent => return Err(Errno::BADMSG),
        DecodedTlsControl::Malformed => return Err(Errno::BADMSG),
    };
    Ok(Ready { bytes, message: None, tls_record_type: Some(content_type) })
}

/// Per-slot Linux io_uring kTLS message state (`msghdr`, `iovec`, control
/// buffer) owned by the ring until the terminal CQE arrives.
#[cfg(target_os = "linux")]
pub(crate) mod ring {
    use core::cell::UnsafeCell;
    use core::fmt;
    use core::ptr::NonNull;

    use rustix::io::Errno;

    use super::{RX_BYTES, RxControlBuffer, TX_BYTES, TxControl, decode_received_ready};
    use crate::net::TlsContentType;
    use crate::sys::{RawBuf, Ready};

    pub(crate) struct Slot {
        header: UnsafeCell<libc::msghdr>,
        iov: UnsafeCell<libc::iovec>,
        tx_control: UnsafeCell<TxControl>,
        rx_control: UnsafeCell<RxControlBuffer>,
    }

    impl fmt::Debug for Slot {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("TlsMessageSlot").finish_non_exhaustive()
        }
    }

    impl Slot {
        pub(crate) fn new() -> Self {
            Self {
                // SAFETY: only raw pointers and integer fields.
                header: UnsafeCell::new(unsafe { core::mem::zeroed() }),
                iov: UnsafeCell::new(libc::iovec { iov_base: core::ptr::null_mut(), iov_len: 0 }),
                tx_control: UnsafeCell::new(TxControl::new(TlsContentType::ApplicationData)),
                rx_control: UnsafeCell::new(RxControlBuffer::zeroed()),
            }
        }

        /// Stages a kTLS `SENDMSG` entry with `TLS_SET_RECORD_TYPE`.
        ///
        /// # Safety
        /// Slot is reserved with no live kernel access, and `buf` outlives the
        /// terminal CQE.
        pub(crate) unsafe fn stage_send(
            &self,
            buf: RawBuf,
            content_type: TlsContentType,
        ) -> Result<NonNull<u8>, Errno> {
            let iov = libc::iovec {
                iov_base: buf.ptr.as_ptr().cast(),
                iov_len: crate::num::usize_from(buf.len),
            };
            // SAFETY: slot is reserved and unreachable to the kernel yet.
            unsafe { self.iov.get().write(iov) };
            // SAFETY: slot is reserved and unreachable to the kernel yet.
            unsafe { self.tx_control.get().write(TxControl::new(content_type)) };
            // SAFETY: msghdr contains only integer and raw pointer fields.
            let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
            header.msg_iov = self.iov.get();
            header.msg_iovlen = 1;
            header.msg_control = self.tx_control.get().cast();
            header.msg_controllen = u16::try_from(TX_BYTES).map_err(|_| Errno::INVAL)?.into();
            // SAFETY: slot is reserved and unreachable to the kernel yet.
            unsafe { self.header.get().write(header) };
            NonNull::new(self.header.get().cast()).ok_or(Errno::INVAL)
        }

        /// Stages a kTLS `RECVMSG` entry with a `TLS_GET_RECORD_TYPE` buffer.
        ///
        /// # Safety
        /// Slot is reserved with no live kernel access, and `buf` outlives the
        /// terminal CQE.
        pub(crate) unsafe fn stage_receive(&self, buf: RawBuf) -> Result<NonNull<u8>, Errno> {
            let iov = libc::iovec {
                iov_base: buf.ptr.as_ptr().cast(),
                iov_len: crate::num::usize_from(buf.len),
            };
            // SAFETY: slot is reserved and unreachable to the kernel yet.
            unsafe { self.iov.get().write(iov) };
            // SAFETY: slot is reserved and unreachable to the kernel yet.
            unsafe { self.rx_control.get().write(RxControlBuffer::zeroed()) };
            // SAFETY: msghdr contains only integer and raw pointer fields.
            let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
            header.msg_iov = self.iov.get();
            header.msg_iovlen = 1;
            header.msg_control = self.rx_control.get().cast();
            header.msg_controllen = u16::try_from(RX_BYTES).map_err(|_| Errno::INVAL)?.into();
            // SAFETY: slot is reserved and unreachable to the kernel yet.
            unsafe { self.header.get().write(header) };
            NonNull::new(self.header.get().cast()).ok_or(Errno::INVAL)
        }

        /// Decodes the received kTLS control record after observing the CQE.
        ///
        /// # Safety
        /// The matching CQE has been observed and no kernel access remains.
        pub(crate) unsafe fn receive_result(&self, bytes: u32) -> Result<Ready, Errno> {
            // SAFETY: CQE published the completed header.
            let header = unsafe { &*self.header.get() };
            // SAFETY: CQE published the completed control buffer.
            let control = unsafe { &*self.rx_control.get() };
            decode_received_ready(header, control, bytes)
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/unix/sys/unix/tls.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../../tests/kani/unix/sys/unix/tls.rs"]
mod proofs;
