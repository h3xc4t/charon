//! Socket families as types, each with the socket types it has.
//!
//! [`SyscallOp::socket`] takes a family and a type that go together, so a pair that no
//! system has does not compile. [`SyscallOp::Socket`] takes any pair, for a caller that
//! picks one at run time, and refuses a wrong one on submission.
//!
#![doc = include_str!("../../tests/doctest/examples/portable/net/family.md")]
//!
//! Code that is generic over the family names the type that it needs, here with
//! `F: Has<Stream>`:
#![doc = include_str!("../../tests/doctest/compile-fail/portable/net/family.md")]
//!
#![cfg_attr(target_os = "linux", doc = "Netlink has no streams:")]
#![cfg_attr(
    target_os = "linux",
    doc = include_str!("../../tests/doctest/compile-fail/linux/net/family.md")
)]
//!
//! Families and types are sealed:
#![doc = include_str!("../../tests/doctest/compile-fail/portable/net/family_sealed.md")]
//!
//! The kernel can still refuse a pair that compiles: a module or transport can be missing,
//! or a privilege.

use crate::buf::KernelSource;
use crate::op::{SocketDomain, SocketType, SyscallOp};
use crate::options::SocketSetup;

mod sealed {
    /// Only this module names families and types.
    pub trait Sealed {}
}

/// A socket family, with its protocol where that decides which types it has.
pub trait Family: sealed::Sealed + Copy {
    /// The same family as a value.
    fn domain(self) -> SocketDomain;
}

/// A socket type.
pub trait Type: sealed::Sealed + Copy {
    /// The same type as a value.
    const VALUE: SocketType;
}

/// This family has sockets of type `T` on this system.
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no sockets of type `{T}` on this system",
    note = "`SyscallOp::Socket` takes a pair that is only known at run time"
)]
pub trait Has<T: Type>: Family {}

macro_rules! types {
    ($(#[cfg($cfg:meta)] $(#[$doc:meta])* $name:ident;)*) => {$(
        #[cfg($cfg)]
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name;

        #[cfg($cfg)]
        impl sealed::Sealed for $name {}

        #[cfg($cfg)]
        impl Type for $name {
            const VALUE: SocketType = SocketType::$name;
        }
    )*};
}

/// Families and their types. A family with a payload has a sample of it for the tests.
macro_rules! families {
    ($(
        #[cfg($cfg:meta)]
        $(#[$doc:meta])*
        $name:ident $(($payload:ty = $sample:expr))? => $domain:expr,
        [$($(#[cfg($only:meta)])? $kind:ident),*];
    )*) => {
        $(
            #[cfg($cfg)]
            $(#[$doc])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
            pub struct $name $((
                /// The protocol.
                pub $payload,
            ))?;

            #[cfg($cfg)]
            impl sealed::Sealed for $name {}

            #[cfg($cfg)]
            impl Family for $name {
                fn domain(self) -> SocketDomain {
                    families!(@domain self, $domain $(, $payload)?)
                }
            }

            $(
                #[cfg(all($cfg $(, $only)?))]
                impl Has<$kind> for $name {}
            )*
        )*

        /// Every family with the types that compile.
        #[cfg(test)]
        const FAMILIES: &[(SocketDomain, &[SocketType])] = &[$(
            #[cfg($cfg)]
            (families!(@sample $domain $(, $sample)?), &[$(
                $(#[cfg($only)])?
                SocketType::$kind,
            )*]),
        )*];
    };
    (@domain $this:ident, $domain:expr, $payload:ty) => { $domain($this.0) };
    (@domain $this:ident, $domain:expr) => { $domain };
    (@sample $domain:expr, $sample:expr) => { $domain($sample) };
    (@sample $domain:expr) => { $domain };
}

types! {
    #[cfg(all())]
    /// A reliable byte stream (`SOCK_STREAM`).
    Stream;
    #[cfg(unix)]
    /// Datagrams (`SOCK_DGRAM`).
    Datagram;
    #[cfg(unix)]
    /// Connected messages that keep their boundaries (`SOCK_SEQPACKET`).
    SeqPacket;
    #[cfg(unix)]
    /// Uncooked frames or kernel messages (`SOCK_RAW`).
    Raw;
    #[cfg(target_os = "linux")]
    /// Reliable datagrams (`SOCK_RDM`).
    Rdm;
}

families! {
    #[cfg(all())]
    /// IPv4: TCP streams, and on Unix UDP datagrams. `SeqPacket` is SCTP.
    Ipv4 => SocketDomain::Ipv4,
    [Stream, #[cfg(unix)] Datagram, #[cfg(any(target_os = "linux", target_os = "freebsd"))] SeqPacket];
    #[cfg(all())]
    /// IPv6, as [`Ipv4`].
    Ipv6 => SocketDomain::Ipv6,
    [Stream, #[cfg(unix)] Datagram, #[cfg(any(target_os = "linux", target_os = "freebsd"))] SeqPacket];
    #[cfg(all())]
    /// Unix-domain. Windows has streams only, and Apple and Redox no `SeqPacket`.
    Unix => SocketDomain::Unix,
    [
        Stream,
        #[cfg(unix)] Datagram,
        #[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "redox")))] SeqPacket
    ];
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    /// VM sockets. Which types there are depends on the transport on Linux.
    Vsock => SocketDomain::Vsock,
    [Stream, #[cfg(target_os = "linux")] Datagram, #[cfg(target_os = "linux")] SeqPacket];
    #[cfg(any(windows, target_os = "freebsd"))]
    /// Hyper-V sockets.
    HyperV => SocketDomain::HyperV, [Stream];
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows
    ))]
    /// Bluetooth serial streams.
    Rfcomm => SocketDomain::Bluetooth(crate::net::BluetoothProtocol::Rfcomm), [Stream];
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    /// Bluetooth packets.
    L2cap => SocketDomain::Bluetooth(crate::net::BluetoothProtocol::L2cap), [SeqPacket];
    #[cfg(target_os = "linux")]
    /// Kernel configuration and events. The kernel treats both types alike.
    Netlink(crate::net::NetlinkProtocol = crate::net::NetlinkProtocol::Route)
        => SocketDomain::Netlink, [Datagram, Raw];
    #[cfg(target_os = "linux")]
    /// Link-layer frames, `Raw` with their header and `Datagram` without.
    Packet(crate::net::PacketProtocol = crate::net::PacketProtocol::All)
        => SocketDomain::Packet, [Datagram, Raw];
    #[cfg(any(target_os = "linux", target_os = "netbsd"))]
    /// CAN frames.
    CanRaw => SocketDomain::Can(crate::net::CanProtocol::Raw), [Raw];
    #[cfg(target_os = "linux")]
    /// CAN messages of several frames (ISO 15765-2).
    CanIsoTp => SocketDomain::Can(crate::net::CanProtocol::IsoTp), [Datagram];
    #[cfg(target_os = "linux")]
    /// CAN messages between named controllers (SAE J1939).
    CanJ1939 => SocketDomain::Can(crate::net::CanProtocol::J1939), [Datagram];
    #[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
    /// Routing messages.
    Route(crate::net::RouteProtocol = crate::net::RouteProtocol::All)
        => SocketDomain::Route, [Raw];
    #[cfg(target_os = "linux")]
    /// Cluster services.
    Tipc => SocketDomain::Tipc, [Stream, Datagram, SeqPacket, Rdm];
    #[cfg(target_os = "linux")]
    /// Low-rate wireless frames, `Raw` with their header and `Datagram` without.
    Ieee802154 => SocketDomain::Ieee802154, [Datagram, Raw];
    #[cfg(target_os = "macos")]
    /// Kernel notifications.
    KernelEvent => SocketDomain::KernelEvent, [Raw];
    #[cfg(target_os = "macos")]
    /// A named kernel control, which decides the type.
    KernelControl => SocketDomain::KernelControl, [Stream, Datagram];
    #[cfg(target_os = "macos")]
    /// Link-layer frames of an interface.
    Ndrv => SocketDomain::Ndrv, [Raw];
}

impl<'fd, S: KernelSource> SyscallOp<'_, 'fd, S> {
    /// [`Socket`](Self::Socket) for a pair that its types prove to go together, with an
    /// optional setup.
    pub fn socket<F: Has<T>, T: Type>(
        family: F,
        kind: T,
        setup: Option<&'fd SocketSetup<'fd>>,
    ) -> Self {
        let _: T = kind;
        Self::Socket { domain: family.domain(), kind: T::VALUE, setup }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/net_family.rs"]
mod tests;
