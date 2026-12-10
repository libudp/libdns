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

use crate::utils::name;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The name used for the reverse lookup of the provided address, in the `in-addr.arpa.` or `ip6.arpa.` domain.
pub fn to_arpa(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(address) => {
            let mut name = String::with_capacity(73);
            for byte in address.octets().iter().rev() {
                name.push(char::from_digit(u32::from(byte & 0xf), 16).unwrap());
                name.push('.');
                name.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
                name.push('.');
            }
            name.push_str("ip6.arpa.");
            name
        }
    }
}

/// Whether the provided address is not a public address, for example a loopback, private or link-local address.
pub fn is_unsafe(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => is_unsafe_ipv4(address),
        IpAddr::V6(address) => is_unsafe_ipv6(address),
    }
}

fn is_unsafe_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 0 || b == 168))
        || (a == 198 && (b == 18 || b == 19 || b == 51))
        || (a == 203 && b == 0)
        || a >= 224
}

fn is_unsafe_ipv6(address: Ipv6Addr) -> bool {
    let groups = address.segments();
    (groups[0] & 0xffc0) == 0xfe80
        || (groups[0] & 0xffc0) == 0xfec0
        || (groups[0] & 0xff00) == 0xff00
        || (groups[0] & 0xfe00) == 0xfc00
        || groups[..6].iter().all(|&group| group == 0)
        || (groups[0] == 0x0064 && groups[1] == 0xff9b)
        || groups[0] == 0x2002
        || (groups[0] == 0x2001 && groups[1] == 0)
}

/// Whether the provided name is `localhost`, a name that ends with `.localhost` or, on Windows, the name of this
/// computer.
pub fn is_localhost(name: &str) -> bool {
    let name = name::normalize(name);
    name == "localhost" || name.ends_with(".localhost") || is_self(&name)
}

fn is_self(name: &str) -> bool {
    cfg!(windows) && std::env::var("COMPUTERNAME").is_ok_and(|host| name::normalize(&host) == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_localhost() {
        assert!(is_localhost("localhost"));
        assert!(is_localhost("LOCALHOST."));
        assert!(is_localhost("app.localhost"));
        assert!(!is_localhost("localhost.example.com"));
        assert!(!is_localhost("example.com"));
    }

    #[test]
    fn reverse_names() {
        let cases = [
            ("192.0.2.1", "1.2.0.192.in-addr.arpa."),
            ("::ffff:192.0.2.1", "1.2.0.192.in-addr.arpa."),
            (
                "2001:DB8:85A3:8D3:1319:8A2E:370:7348",
                "8.4.3.7.0.7.3.0.e.2.a.8.9.1.3.1.3.d.8.0.3.a.5.8.8.b.d.0.1.0.0.2.ip6.arpa.",
            ),
            (
                "2001:db8::1",
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
            ),
            (
                "::1",
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
            ),
            (
                "fe80::1",
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.",
            ),
        ];
        for (address, expected) in cases {
            assert_eq!(to_arpa(address.parse().unwrap()), expected, "{address}");
        }
    }

    #[test]
    fn unsafe_ipv4() {
        let cases = [
            ("0.0.0.0", true),
            ("10.1.2.3", true),
            ("100.64.0.1", true),
            ("100.128.0.1", false),
            ("127.0.0.1", true),
            ("169.254.1.1", true),
            ("172.16.0.1", true),
            ("172.32.0.1", false),
            ("192.0.0.1", true),
            ("192.0.2.1", true),
            ("192.168.1.1", true),
            ("198.18.0.1", true),
            ("198.20.0.1", false),
            ("198.51.100.1", true),
            ("203.0.113.1", true),
            ("224.0.0.1", true),
            ("240.0.0.1", true),
            ("255.255.255.255", true),
            ("8.8.8.8", false),
        ];
        for (address, special) in cases {
            assert_eq!(is_unsafe(address.parse().unwrap()), special, "{address}");
        }
    }

    #[test]
    fn unsafe_ipv6() {
        let cases = [
            ("::", true),
            ("::1", true),
            ("fe80::1", true),
            ("febf::1", true),
            ("fec0::1", true),
            ("ff02::1", true),
            ("fc00::1", true),
            ("fe00::1", false),
            ("::ffff:127.0.0.1", true),
            ("::ffff:8.8.8.8", false),
            ("2001:4860:4860::8888", false),
            ("64:ff9b::7f00:1", true),
            ("64:ff9b:1::a00:1", true),
            ("64:ff9a::1", false),
            ("2002:7f00:1::", true),
            ("2003::1", false),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", true),
            ("::7f00:1", true),
        ];
        for (address, special) in cases {
            assert_eq!(is_unsafe(address.parse().unwrap()), special, "{address}");
        }
    }
}
