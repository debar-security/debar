use std::mem::size_of;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

pub(super) enum SocketAddress {
    Version4(libc::sockaddr_in),
    Version6(libc::sockaddr_in6),
    Local(libc::sockaddr_un),
}

impl SocketAddress {
    pub(super) fn of_network(address: SocketAddr) -> Option<Self> {
        Some(match address {
            SocketAddr::V4(address) => Self::Version4(libc::sockaddr_in {
                sin_family: family_number(libc::AF_INET)?,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            }),
            SocketAddr::V6(address) => Self::Version6(libc::sockaddr_in6 {
                sin6_family: family_number(libc::AF_INET6)?,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo().to_be(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            }),
        })
    }

    pub(super) fn of_path(path: &Path) -> Option<Self> {
        let name = path.as_os_str().as_bytes();
        let mut local = libc::sockaddr_un {
            sun_family: family_number(libc::AF_UNIX)?,
            sun_path: [0; 108],
        };
        if name.is_empty() || name.contains(&0) || name.len() >= local.sun_path.len() {
            return None;
        }
        for (place, byte) in local.sun_path.iter_mut().zip(name) {
            *place = libc::c_char::from_ne_bytes([*byte]);
        }
        Some(Self::Local(local))
    }

    pub(super) fn family(&self) -> libc::c_int {
        match self {
            Self::Version4(_) => libc::AF_INET,
            Self::Version6(_) => libc::AF_INET6,
            Self::Local(_) => libc::AF_UNIX,
        }
    }

    pub(super) fn as_raw(&self) -> (*const libc::sockaddr, usize) {
        match self {
            Self::Version4(address) => {
                ((&raw const *address).cast(), size_of::<libc::sockaddr_in>())
            }
            Self::Version6(address) => (
                (&raw const *address).cast(),
                size_of::<libc::sockaddr_in6>(),
            ),
            Self::Local(address) => ((&raw const *address).cast(), size_of::<libc::sockaddr_un>()),
        }
    }
}

fn family_number(family: libc::c_int) -> Option<libc::sa_family_t> {
    libc::sa_family_t::try_from(family).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::SocketAddress;
    use std::path::Path;

    #[test]
    fn a_path_is_written_whole_and_ended_with_a_zero() {
        let Some(SocketAddress::Local(local)) = SocketAddress::of_path(Path::new("/run/d.sock"))
        else {
            panic!("a short path is usable");
        };
        let written: Vec<u8> = local
            .sun_path
            .iter()
            .map(|byte| byte.to_ne_bytes()[0])
            .take_while(|byte| *byte != 0)
            .collect();
        assert_eq!(written, b"/run/d.sock");
    }

    #[test]
    fn a_path_too_long_empty_or_holding_a_zero_is_unusable() {
        let longest = format!("/{}", "a".repeat(106));
        assert!(SocketAddress::of_path(Path::new(&longest)).is_some());
        let too_long = format!("/{}", "a".repeat(107));
        assert!(SocketAddress::of_path(Path::new(&too_long)).is_none());
        assert!(SocketAddress::of_path(Path::new("")).is_none());
        assert!(SocketAddress::of_path(Path::new("/run/a\0b")).is_none());
    }

    #[test]
    fn a_network_address_is_written_in_network_order() {
        let Some(SocketAddress::Version4(address)) =
            SocketAddress::of_network("127.0.0.1:8311".parse().unwrap())
        else {
            panic!("an IPv4 address");
        };
        assert_eq!(address.sin_port.to_ne_bytes(), 8311_u16.to_be_bytes());
        assert_eq!(address.sin_addr.s_addr.to_ne_bytes(), [127, 0, 0, 1]);
        let Some(SocketAddress::Version6(address)) =
            SocketAddress::of_network("[::1]:8311".parse().unwrap())
        else {
            panic!("an IPv6 address");
        };
        assert_eq!(address.sin6_addr.s6_addr[15], 1);
        assert_eq!(address.sin6_port.to_ne_bytes(), 8311_u16.to_be_bytes());
    }
}
