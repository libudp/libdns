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

use crate::hooks::element_provider::ElementProvider;
use crate::utils::lookups::lookup_policy::LookupPolicy;
use crate::utils::name;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::{fs, io};

/// Implementation of [`ElementProvider`] which uses the entries of a hosts file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefaultElementProvider {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl DefaultElementProvider {
    /// The path of the hosts file of the system.
    pub fn path() -> PathBuf {
        #[cfg(windows)]
        {
            let root = std::env::var_os("SystemRoot")
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
            root.join(r"system32\drivers\etc\hosts")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/etc/hosts")
        }
    }

    /// Creates a [`DefaultElementProvider`] from the hosts file of the system. It is empty if the file could not
    /// be read.
    pub fn system() -> Self {
        let path = Self::path();
        match Self::read(&path) {
            Ok(provider) => provider,
            Err(error) => {
                log::debug!("Failed to read {}: {error}", path.display());
                Self::default()
            }
        }
    }

    /// Creates a [`DefaultElementProvider`] from the hosts file at the provided path.
    ///
    /// # Errors
    ///
    /// Returns an error if the file could not be read.
    pub fn read(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self::parse(&decode(&fs::read(path)?)))
    }

    /// Creates a [`DefaultElementProvider`] from the content of a hosts file. Lines that are not valid are ignored.
    pub fn parse(content: &str) -> Self {
        let mut entries: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for line in content.lines() {
            let mut parts = line
                .split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace();
            let first = parts.next();
            if first.is_none() {
                continue;
            }
            let address = parse_address(first.unwrap());
            if address.is_none() {
                continue;
            }
            let address = address.unwrap();
            for host in parts {
                entries
                    .entry(name::normalize(host).into_owned())
                    .or_default()
                    .push(address);
            }
        }
        Self { entries }
    }

    /// Whether this provider has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl ElementProvider for DefaultElementProvider {
    fn element_by_name(&self, name: &str, policy: LookupPolicy) -> Option<IpAddr> {
        self.elements_by_name(name, policy).first().copied()
    }

    fn elements_by_name(&self, name: &str, policy: LookupPolicy) -> Vec<IpAddr> {
        let addresses = self.entries.get(name::normalize(name).as_ref());
        match addresses {
            Some(addresses) => policy.select(addresses.iter().copied()),
            None => Vec::new(),
        }
    }
}

fn parse_address(address: &str) -> Option<IpAddr> {
    address.split('%').next()?.parse().ok()
}

fn decode(bytes: &[u8]) -> String {
    let utf16 = |bytes: &[u8], read: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| read([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::testing::ip;

    const FILE: &str = "\
# the loopback
127.0.0.1\tlocalhost  Loopback.Example # a comment
::1 localhost ip6-localhost
fe80::1%lo0 router

192.0.2.10 app.example.com
2001:db8::10 app.example.com
192.0.2.11 app.example.com
192.0.2.99
not-an-address bad.example.com
";

    #[test]
    fn reads_names_ignoring_case() {
        let provider = DefaultElementProvider::parse(FILE);
        let policy = LookupPolicy::IPV4_PREFERRED;
        assert_eq!(
            provider.elements_by_name("localhost", policy),
            [ip("127.0.0.1"), ip("::1")]
        );
        assert_eq!(
            provider.elements_by_name("LOOPBACK.example", policy),
            [ip("127.0.0.1")]
        );
        assert_eq!(
            provider.elements_by_name("ip6-localhost", policy),
            [ip("::1")]
        );
        assert_eq!(provider.elements_by_name("router", policy), [ip("fe80::1")]);
    }

    #[test]
    fn skips_lines_that_are_not_valid() {
        let provider = DefaultElementProvider::parse(FILE);
        assert!(
            provider
                .elements_by_name("bad.example.com", LookupPolicy::IPV4_PREFERRED)
                .is_empty()
        );
        assert!(
            provider
                .elements_by_name("unknown.example.com", LookupPolicy::IPV4_PREFERRED)
                .is_empty()
        );
        assert!(DefaultElementProvider::parse("# only a comment\n\n").is_empty());
    }

    #[test]
    fn respects_policy() {
        let provider = DefaultElementProvider::parse(FILE);
        let name = "app.example.com";
        assert_eq!(
            provider.elements_by_name(name, LookupPolicy::IPV4_ONLY),
            [ip("192.0.2.10"), ip("192.0.2.11")]
        );
        assert_eq!(
            provider.elements_by_name(name, LookupPolicy::IPV6_ONLY),
            [ip("2001:db8::10")]
        );
        assert_eq!(
            provider.elements_by_name(name, LookupPolicy::IPV4_PREFERRED),
            [ip("192.0.2.10"), ip("192.0.2.11"), ip("2001:db8::10")]
        );
        assert_eq!(
            provider.elements_by_name(name, LookupPolicy::IPV6_PREFERRED),
            [ip("2001:db8::10"), ip("192.0.2.10"), ip("192.0.2.11")]
        );
    }

    #[test]
    fn trailing_dot() {
        let provider = DefaultElementProvider::parse("192.0.2.1 example.com.\n");
        assert_eq!(
            provider.elements_by_name("example.com", LookupPolicy::IPV4_ONLY),
            [ip("192.0.2.1")]
        );
        assert_eq!(
            provider.elements_by_name("EXAMPLE.com.", LookupPolicy::IPV4_ONLY),
            [ip("192.0.2.1")]
        );
    }

    #[test]
    fn decodes_with_bom() {
        let text = "192.0.2.1 example.com\n";
        let le: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let be: Vec<u8> = [0xfe, 0xff]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        let utf8: Vec<u8> = [0xef, 0xbb, 0xbf].into_iter().chain(text.bytes()).collect();
        for bytes in [le, be, utf8, text.as_bytes().to_vec()] {
            assert_eq!(decode(&bytes), text);
        }
    }
}
