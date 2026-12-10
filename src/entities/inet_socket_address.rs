/*
 * Copyright 2026 Ada Morgan, John Regan and the libudp-dns contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::utils::buffer::check;
use getifaddrs::if_nametoindex;
use std::borrow::Cow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::str::FromStr;

/// An IP socket address (IP address + port number).
///
/// It can also be a pair (hostname + port number), in which case the address is said to be unresolved.
#[derive(Clone, Debug)]
pub struct InetSocketAddress {
    host: Option<String>,
    holder: Holder,
}

#[derive(Clone, Copy, Debug)]
enum Holder {
    Resolved(SocketAddr),
    Unresolved { port: u16 },
}

impl InetSocketAddress {
    /// Creates a socket address from an IP address and a port number.
    pub fn new(address: IpAddr, port: u16) -> Self {
        SocketAddr::new(address, port).into()
    }

    /// Creates a socket address from a hostname, its IP address and a port number.
    pub fn create_resolved(host: impl Into<String>, address: IpAddr, port: u16) -> Self {
        Self {
            host: Some(host.into()),
            holder: Holder::Resolved(SocketAddr::new(address, port)),
        }
    }

    /// Creates an unresolved socket address from a hostname and a port number.
    ///
    /// No attempt will be made to resolve the hostname.
    pub fn create_unresolved(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: Some(host.into()),
            holder: Holder::Unresolved { port },
        }
    }

    pub(crate) fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Returns the hostname, or the string form of the address if it doesn't have a hostname.
    pub fn host_string(&self) -> Cow<'_, str> {
        match (&self.host, &self.holder) {
            (Some(host), _) => Cow::Borrowed(host),
            (None, Holder::Resolved(address)) => Cow::Owned(address.ip().to_string()),
            (None, Holder::Unresolved { .. }) => Cow::Borrowed(""),
        }
    }

    /// Gets the IP address, or `None` if it is unresolved.
    pub fn address(&self) -> Option<IpAddr> {
        self.socket_addr().map(|address| address.ip())
    }

    /// Gets the [`SocketAddr`], or `None` if it is unresolved.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self.holder {
            Holder::Resolved(address) => Some(address),
            Holder::Unresolved { .. } => None,
        }
    }

    /// Gets the port number.
    pub fn port(&self) -> u16 {
        match self.holder {
            Holder::Resolved(address) => address.port(),
            Holder::Unresolved { port } => port,
        }
    }

    /// Checks whether the address has been resolved or not.
    pub fn is_unresolved(&self) -> bool {
        matches!(self.holder, Holder::Unresolved { .. })
    }
}

impl From<SocketAddr> for InetSocketAddress {
    fn from(address: SocketAddr) -> Self {
        Self {
            host: None,
            holder: Holder::Resolved(address),
        }
    }
}

impl PartialEq for InetSocketAddress {
    fn eq(&self, other: &Self) -> bool {
        match (&self.holder, &other.holder) {
            (Holder::Resolved(address), Holder::Resolved(other)) => address == other,
            (Holder::Unresolved { port }, Holder::Unresolved { port: other_port }) => {
                port == other_port
                    && self
                        .host_string()
                        .eq_ignore_ascii_case(&other.host_string())
            }
            _ => false,
        }
    }
}

impl Eq for InetSocketAddress {}

impl Hash for InetSocketAddress {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match &self.holder {
            Holder::Resolved(address) => address.hash(state),
            Holder::Unresolved { port } => {
                self.host_string().to_ascii_lowercase().hash(state);
                port.hash(state);
            }
        }
    }
}

impl fmt::Display for InetSocketAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.host, &self.holder) {
            (Some(host), Holder::Resolved(address)) => write!(f, "{host}/{address}"),
            (None, Holder::Resolved(address)) => write!(f, "{address}"),
            (_, Holder::Unresolved { port }) => {
                write!(f, "{}/<unresolved>:{port}", self.host_string())
            }
        }
    }
}

impl FromStr for InetSocketAddress {
    type Err = io::Error;

    fn from_str(text: &str) -> io::Result<Self> {
        if let Ok(address) = text.parse::<SocketAddr>() {
            return Ok(address.into());
        }
        if let Some(address) = parse_zone(text)? {
            return Ok(address.into());
        }
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| check(format!("Provided address {text:?} has no port")))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| check(format!("Provided address {text:?} has an invalid port")))?;
        let valid = !host.is_empty()
            && !host.contains(['[', ']', ':', '%', '/'])
            && !host.chars().any(char::is_whitespace);
        if !valid {
            return Err(check(format!(
                "Provided address {text:?} has an invalid host"
            )));
        }
        Ok(Self::create_unresolved(host, port))
    }
}

fn parse_zone(text: &str) -> io::Result<Option<SocketAddr>> {
    if !text.starts_with('[') {
        return Ok(None);
    }
    let (inner, port) = match text[1..].split_once("]:") {
        Some(parts) => parts,
        None => return Ok(None),
    };
    let (address, zone) = match inner.split_once('%') {
        Some(parts) => parts,
        None => return Ok(None),
    };
    let address: Ipv6Addr = address
        .parse()
        .map_err(|_| check(format!("Provided address {text:?} has an invalid host")))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| check(format!("Provided address {text:?} has an invalid port")))?;
    let scope = if_nametoindex(zone).map_err(|_| {
        check(format!(
            "Provided address {text:?} refers to an unknown interface {zone:?}"
        ))
    })?;
    Ok(Some(SocketAddrV6::new(address, port, 0, scope).into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::testing::ip;

    mod parsing {
        use super::*;

        #[test]
        fn zone_name() {
            // The interface with the index 1 is the loopback interface on the usual systems.
            let name = getifaddrs::if_indextoname(1).unwrap();
            let text = format!("[fe80::1%{name}]:53");
            let address: InetSocketAddress = text.parse().unwrap();
            let Some(SocketAddr::V6(socket)) = address.socket_addr() else {
                unreachable!()
            };
            assert_eq!(1, socket.scope_id());
            assert!(
                "[fe80::1%no-such-interface-0]:53"
                    .parse::<InetSocketAddress>()
                    .is_err()
            );
        }

        #[test]
        fn address_with_port() {
            let ipv4: InetSocketAddress = "192.0.2.1:53".parse().unwrap();
            assert_eq!(ipv4.socket_addr(), Some("192.0.2.1:53".parse().unwrap()));
            let ipv6: InetSocketAddress = "[2001:db8::1]:5353".parse().unwrap();
            assert_eq!(
                ipv6.socket_addr(),
                Some("[2001:db8::1]:5353".parse().unwrap())
            );
            let zone: InetSocketAddress = "[fe80::1%2]:53".parse().unwrap();
            assert_eq!(zone.socket_addr(), Some("[fe80::1%2]:53".parse().unwrap()));
        }

        #[test]
        fn parses_unresolved_host() {
            let address: InetSocketAddress = "ns1.example.com:53".parse().unwrap();
            assert!(address.is_unresolved());
            assert_eq!(
                (address.host_string().into_owned(), address.port()),
                ("ns1.example.com".to_owned(), 53)
            );
        }

        #[test]
        fn rejects_garbage() {
            for text in [
                "",
                "example.com",
                ":53",
                "example.com:",
                "example.com:70000",
                "::1:53",
                "a b:53",
                "[::1]",
                "[::1]:x",
            ] {
                assert!(text.parse::<InetSocketAddress>().is_err(), "{text:?}");
            }
        }
    }

    mod values {
        use super::*;

        #[test]
        fn resolved_addresses() {
            let plain = InetSocketAddress::new(ip("192.0.2.1"), 53);
            assert!(!plain.is_unresolved());
            assert_eq!((plain.address(), plain.port()), (Some(ip("192.0.2.1")), 53));
            assert_eq!(plain.host_string(), "192.0.2.1");
            assert_eq!(plain.to_string(), "192.0.2.1:53");

            let named = InetSocketAddress::create_resolved("ns1", ip("2001:db8::1"), 5353);
            assert_eq!(named.host_string(), "ns1");
            assert_eq!(
                named.socket_addr(),
                Some("[2001:db8::1]:5353".parse().unwrap())
            );
            assert_eq!(named.to_string(), "ns1/[2001:db8::1]:5353");
        }

        #[test]
        fn unresolved_addresses() {
            let unresolved = InetSocketAddress::create_unresolved("ns1", 53);
            assert!(unresolved.is_unresolved());
            assert_eq!(
                (
                    unresolved.address(),
                    unresolved.socket_addr(),
                    unresolved.port()
                ),
                (None, None, 53)
            );
            assert_eq!(unresolved.host_string(), "ns1");
            assert_eq!(unresolved.to_string(), "ns1/<unresolved>:53");
        }

        #[test]
        fn resolved_ignores_host() {
            let address = InetSocketAddress::new(ip("192.0.2.1"), 53);
            assert_eq!(
                address,
                InetSocketAddress::create_resolved("ns1", ip("192.0.2.1"), 53)
            );
            assert_ne!(address, InetSocketAddress::new(ip("192.0.2.1"), 54));
            assert_ne!(address, InetSocketAddress::new(ip("192.0.2.2"), 53));
        }

        #[test]
        fn unresolved_ignores_host_case() {
            let unresolved = InetSocketAddress::create_unresolved("NS1", 53);
            assert_eq!(unresolved, InetSocketAddress::create_unresolved("ns1", 53));
            assert_ne!(unresolved, InetSocketAddress::create_unresolved("ns1", 54));
            assert_ne!(unresolved, InetSocketAddress::create_unresolved("ns2", 53));
            assert_ne!(
                unresolved,
                InetSocketAddress::create_resolved("ns1", ip("192.0.2.1"), 53)
            );
        }
    }
}
