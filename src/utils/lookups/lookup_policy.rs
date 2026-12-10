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

use crate::entities::inet_socket_address::InetSocketAddress;
use crate::entities::record_type::RecordType;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

/// Describes characteristics that can be applied to a lookup operation.
///
/// In particular, it is used to specify the ordering and which filtering should be performed when looking up host
/// addresses.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LookupPolicy(u8);

impl LookupPolicy {
    /// Characteristic value signifying if IPv4 addresses need to be queried during lookup.
    pub const IPV4: u8 = 1 << 0;
    /// Characteristic value signifying if IPv6 addresses need to be queried during lookup.
    pub const IPV6: u8 = 1 << 1;
    /// Characteristic value signifying if IPv4 addresses should be returned first.
    pub const IPV4_FIRST: u8 = 1 << 2;
    /// Characteristic value signifying if IPv6 addresses should be returned first.
    pub const IPV6_FIRST: u8 = 1 << 3;

    /// Creates a [`LookupPolicy`] instance with the given characteristics value.
    ///
    /// # Errors
    ///
    /// Returns an error if the characteristics value has neither [`IPV4`](Self::IPV4) nor [`IPV6`](Self::IPV6),
    /// has a `FIRST` value without its IP version or has both `FIRST` values.
    pub fn of(characteristics: u8) -> io::Result<Self> {
        let all = Self::IPV4 | Self::IPV6 | Self::IPV4_FIRST | Self::IPV6_FIRST;
        let has = |characteristic: u8| characteristics & characteristic != 0;
        let message = if characteristics & !all != 0 {
            "Provided characteristics are unknown"
        } else if !has(Self::IPV4) && !has(Self::IPV6) {
            "IPV4 or IPV6 is required"
        } else if has(Self::IPV4_FIRST) && has(Self::IPV6_FIRST) {
            "Cannot provide both IPV4_FIRST and IPV6_FIRST"
        } else if has(Self::IPV4_FIRST) && !has(Self::IPV4) {
            "IPV4_FIRST requires IPV4"
        } else if has(Self::IPV6_FIRST) && !has(Self::IPV6) {
            "IPV6_FIRST requires IPV6"
        } else {
            return Ok(Self(characteristics));
        };
        Err(io::Error::new(io::ErrorKind::InvalidInput, message))
    }

    /// Returns the set of characteristics of this lookup policy.
    pub const fn characteristics(self) -> u8 {
        self.0
    }

    /// Creates the default lookup policy of this machine.
    ///
    /// IPv6 addresses are only queried if this machine has a route to IPv6.
    pub fn detect() -> Self {
        Self(if is_ipv6_reachable() {
            Self::IPV4 | Self::IPV6 | Self::IPV4_FIRST
        } else {
            Self::IPV4
        })
    }

    /// Whether IPv4 addresses need to be queried during lookup.
    pub const fn allows_ipv4(self) -> bool {
        self.0 & Self::IPV4 != 0
    }

    /// Whether IPv6 addresses need to be queried during lookup.
    pub const fn allows_ipv6(self) -> bool {
        self.0 & Self::IPV6 != 0
    }

    /// Whether IPv6 addresses should be returned first.
    pub const fn prefers_ipv6(self) -> bool {
        matches!(self.first(), Some(true))
    }

    /// The record types that need to be queried during lookup.
    pub fn record_types(self) -> &'static [RecordType] {
        match (self.allows_ipv4(), self.allows_ipv6()) {
            (true, true) => &[RecordType::A, RecordType::AAAA],
            (true, false) => &[RecordType::A],
            _ => &[RecordType::AAAA],
        }
    }

    /// The loopback address of the IP version that is returned first.
    pub fn loopback(self) -> IpAddr {
        if self.prefers_ipv6() {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
    }

    /// The position of the provided address in the ordering of this policy, lower values are returned first.
    pub fn rank(self, address: &IpAddr) -> u8 {
        self.first().map_or(0, |ipv6_first| {
            u8::from(address.to_canonical().is_ipv6() != ipv6_first)
        })
    }

    /// The position of the provided origin in the ordering of this policy. Unresolved origins are last.
    pub fn rank_origin(self, origin: &InetSocketAddress) -> u8 {
        origin.address().map_or(2, |address| self.rank(&address))
    }

    /// Creates a list of the provided addresses with the filtering and the ordering of this policy applied.
    pub fn select(self, addresses: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
        let mut selected: Vec<IpAddr> = addresses
            .into_iter()
            .map(|address| address.to_canonical())
            .filter(|address| {
                if address.is_ipv6() {
                    self.allows_ipv6()
                } else {
                    self.allows_ipv4()
                }
            })
            .collect();
        selected.sort_by_key(|address| self.rank(address));
        selected
    }

    const fn first(self) -> Option<bool> {
        if self.0 & Self::IPV6_FIRST != 0 || (self.allows_ipv6() && !self.allows_ipv4()) {
            Some(true)
        } else if self.0 & Self::IPV4_FIRST != 0 || (self.allows_ipv4() && !self.allows_ipv6()) {
            Some(false)
        } else {
            None
        }
    }
}

impl fmt::Debug for LookupPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = [
            (Self::IPV4, "IPV4"),
            (Self::IPV6, "IPV6"),
            (Self::IPV4_FIRST, "IPV4_FIRST"),
            (Self::IPV6_FIRST, "IPV6_FIRST"),
        ];
        let set: Vec<&str> = names
            .iter()
            .filter(|(flag, _)| self.0 & flag != 0)
            .map(|&(_, name)| name)
            .collect();
        write!(f, "LookupPolicy({})", set.join(" | "))
    }
}

impl LookupPolicy {
    pub(crate) const IPV4_ONLY: Self = Self(Self::IPV4);
    pub(crate) const IPV6_ONLY: Self = Self(Self::IPV6);
}

#[cfg(test)]
impl LookupPolicy {
    pub(crate) const IPV4_PREFERRED: Self = Self(Self::IPV4 | Self::IPV6 | Self::IPV4_FIRST);
    pub(crate) const IPV6_PREFERRED: Self = Self(Self::IPV4 | Self::IPV6 | Self::IPV6_FIRST);
    pub(crate) const UNORDERED: Self = Self(Self::IPV4 | Self::IPV6);
}

fn is_ipv6_reachable() -> bool {
    UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|socket| {
            socket.connect((
                Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
                53,
            ))
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::testing::ip;

    #[test]
    fn characteristics() {
        let valid = [
            LookupPolicy::IPV4,
            LookupPolicy::IPV6,
            LookupPolicy::IPV4 | LookupPolicy::IPV6,
            LookupPolicy::IPV4 | LookupPolicy::IPV4_FIRST,
            LookupPolicy::IPV6 | LookupPolicy::IPV6_FIRST,
            LookupPolicy::IPV4 | LookupPolicy::IPV6 | LookupPolicy::IPV4_FIRST,
            LookupPolicy::IPV4 | LookupPolicy::IPV6 | LookupPolicy::IPV6_FIRST,
        ];
        for characteristics in valid {
            assert_eq!(
                LookupPolicy::of(characteristics).unwrap().characteristics(),
                characteristics
            );
        }

        let invalid = [
            0,
            LookupPolicy::IPV4_FIRST,
            LookupPolicy::IPV6_FIRST,
            LookupPolicy::IPV4 | LookupPolicy::IPV6_FIRST,
            LookupPolicy::IPV6 | LookupPolicy::IPV4_FIRST,
            LookupPolicy::IPV4
                | LookupPolicy::IPV6
                | LookupPolicy::IPV4_FIRST
                | LookupPolicy::IPV6_FIRST,
            LookupPolicy::IPV4 | 1 << 4,
        ];
        for characteristics in invalid {
            let error = LookupPolicy::of(characteristics).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "{characteristics:#b}"
            );
        }
    }

    #[test]
    fn ip_versions() {
        let cases = [
            (
                LookupPolicy::IPV4_ONLY,
                true,
                false,
                false,
                vec![RecordType::A],
                ip("127.0.0.1"),
            ),
            (
                LookupPolicy::IPV6_ONLY,
                false,
                true,
                true,
                vec![RecordType::AAAA],
                ip("::1"),
            ),
            (
                LookupPolicy::IPV4_PREFERRED,
                true,
                true,
                false,
                vec![RecordType::A, RecordType::AAAA],
                ip("127.0.0.1"),
            ),
            (
                LookupPolicy::IPV6_PREFERRED,
                true,
                true,
                true,
                vec![RecordType::A, RecordType::AAAA],
                ip("::1"),
            ),
            (
                LookupPolicy::UNORDERED,
                true,
                true,
                false,
                vec![RecordType::A, RecordType::AAAA],
                ip("127.0.0.1"),
            ),
        ];
        for (policy, ipv4, ipv6, prefers_ipv6, codes, loopback) in cases {
            assert_eq!(policy.allows_ipv4(), ipv4, "{policy:?}");
            assert_eq!(policy.allows_ipv6(), ipv6, "{policy:?}");
            assert_eq!(policy.prefers_ipv6(), prefers_ipv6, "{policy:?}");
            assert_eq!(policy.record_types(), codes, "{policy:?}");
            assert_eq!(policy.loopback(), loopback, "{policy:?}");
        }
    }

    #[test]
    fn selects_and_sorts_addresses() {
        let addresses = [
            ip("2001:db8::1"),
            ip("192.0.2.1"),
            ip("2001:db8::2"),
            ip("192.0.2.2"),
            ip("::ffff:192.0.2.3"),
        ];

        let ipv4 = vec![ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")];
        assert_eq!(LookupPolicy::IPV4_ONLY.select(addresses), ipv4);

        let ipv6 = vec![ip("2001:db8::1"), ip("2001:db8::2")];
        assert_eq!(LookupPolicy::IPV6_ONLY.select(addresses), ipv6);

        assert_eq!(
            LookupPolicy::IPV4_PREFERRED.select(addresses),
            [ipv4.clone(), ipv6.clone()].concat()
        );
        assert_eq!(
            LookupPolicy::IPV6_PREFERRED.select(addresses),
            [ipv6, ipv4].concat()
        );

        let unordered = vec![
            ip("2001:db8::1"),
            ip("192.0.2.1"),
            ip("2001:db8::2"),
            ip("192.0.2.2"),
            ip("192.0.2.3"),
        ];
        assert_eq!(LookupPolicy::UNORDERED.select(addresses), unordered);
    }

    #[test]
    fn ranks_without_dropping() {
        let mut addresses = vec![
            ip("2001:db8::1"),
            ip("192.0.2.1"),
            ip("2001:db8::2"),
            ip("192.0.2.2"),
        ];
        addresses.sort_by_key(|address| LookupPolicy::IPV4_ONLY.rank(address));
        assert_eq!(
            addresses,
            [
                ip("192.0.2.1"),
                ip("192.0.2.2"),
                ip("2001:db8::1"),
                ip("2001:db8::2")
            ]
        );

        addresses.sort_by_key(|address| LookupPolicy::IPV6_PREFERRED.rank(address));
        assert_eq!(
            addresses,
            [
                ip("2001:db8::1"),
                ip("2001:db8::2"),
                ip("192.0.2.1"),
                ip("192.0.2.2")
            ]
        );

        assert!(
            addresses
                .iter()
                .all(|address| LookupPolicy::UNORDERED.rank(address) == 0)
        );
    }
}
