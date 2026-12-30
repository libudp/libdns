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

use crate::utils::lookups::lookup_policy::LookupPolicy;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::Path;
use std::time::Duration;
use std::{env, fs, io};

pub(crate) const DNS_PORT: u16 = 53;

pub(crate) const MAX_NDOTS: u32 = 15;
const MAX_TIMEOUT: u32 = 30;
pub(crate) const MAX_ATTEMPTS: u32 = 5;

/// The lookup configuration of the system: the name servers, the search domains and the options of `resolv.conf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupConfig {
    /// The addresses of the name servers (`nameserver`).
    pub origins: Vec<SocketAddr>,
    /// The search list for host name lookup (`search` or `domain`).
    pub search: Vec<String>,
    /// The number of dots which must appear in a name before an initial absolute query will be made (`ndots`).
    pub ndots: u32,
    /// The amount of time to wait for a response from a name server (`timeout`).
    pub timeout: Duration,
    /// The number of times a query is sent to the name servers before giving up (`attempts`).
    pub attempts: u32,
    /// Whether the name servers are used in turn instead of always starting with the first one (`rotate`).
    pub rotate: bool,
}

impl Default for LookupConfig {
    fn default() -> Self {
        Self {
            origins: Vec::new(),
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(5),
            attempts: 2,
            rotate: false,
        }
    }
}

impl LookupConfig {
    /// Creates the [`LookupConfig`] of the system.
    ///
    /// On Windows the name servers and suffixes of the network adapters and the search list of the registry are
    /// used, on other systems `/etc/resolv.conf`. The
    /// search list of the `LOCALDOMAIN` environment variable and the options of `RES_OPTIONS` are applied. If no
    /// name server is found, public name servers are used.
    pub fn system() -> Self {
        let mut config = system_config();
        if let Ok(domains) = env::var("LOCALDOMAIN") {
            config.search = domains.split_whitespace().map(str::to_owned).collect();
        }
        if let Ok(options) = env::var("RES_OPTIONS") {
            config.apply_options(options.split_whitespace());
        }
        if config.origins.is_empty() {
            let policy = LookupPolicy::detect();
            log::warn!(
                "Using the fallback name servers for {policy:?} due to the missing configuration"
            );
            config.origins = fallback_origins(policy);
        }
        config
    }

    /// Creates a [`LookupConfig`] from the `resolv.conf` file at the provided path.
    ///
    /// # Errors
    ///
    /// Returns an error if the file could not be read.
    pub fn read(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self::parse(&String::from_utf8_lossy(&fs::read(path)?)))
    }

    /// Creates a [`LookupConfig`] from the content of a `resolv.conf` file. Lines that are not valid are ignored.
    pub fn parse(content: &str) -> Self {
        let mut config = Self::default();
        for line in content.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }

            let mut words = line.split_whitespace();
            match words.next() {
                Some("nameserver") => {
                    config
                        .origins
                        .extend(words.next().and_then(parse_nameserver));
                }
                Some("search") => config.search = words.map(str::to_owned).collect(),
                Some("domain") => {
                    config.search = words.next().map(str::to_owned).into_iter().collect()
                }
                Some("options") => config.apply_options(words),
                _ => {}
            }
        }
        config
    }

    fn apply_options<'a>(&mut self, options: impl IntoIterator<Item = &'a str>) {
        for option in options {
            if option == "rotate" {
                self.rotate = true;
            } else if let Some((key, value)) = option.split_once(':') {
                let value = match value.parse::<u32>() {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                // The same limits as the resolver of glibc, see resolv.conf(5).
                match key {
                    "ndots" => self.ndots = value.min(MAX_NDOTS),
                    "timeout" => {
                        self.timeout = Duration::from_secs(u64::from(value.clamp(1, MAX_TIMEOUT)))
                    }
                    "attempts" => self.attempts = value.clamp(1, MAX_ATTEMPTS),
                    _ => {}
                }
            }
        }
    }
}

fn fallback_origins(policy: LookupPolicy) -> Vec<SocketAddr> {
    let addresses: [IpAddr; 2] = if policy.prefers_ipv6() {
        [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844)),
        ]
    } else {
        [IpAddr::from([8, 8, 8, 8]), IpAddr::from([8, 8, 4, 4])]
    };
    addresses
        .into_iter()
        .map(|address| SocketAddr::new(address, DNS_PORT))
        .collect()
}

fn parse_nameserver(address: &str) -> Option<SocketAddr> {
    let (address, zone) = match address.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (address, None),
    };
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V6(address) => {
            let scope = zone.map_or(Some(0), |zone| zone.parse().ok())?;
            Some(SocketAddr::V6(SocketAddrV6::new(
                address, DNS_PORT, 0, scope,
            )))
        }
        address => Some(SocketAddr::new(address, DNS_PORT)),
    }
}

#[cfg(not(windows))]
fn system_config() -> LookupConfig {
    const PATH: &str = "/etc/resolv.conf";
    LookupConfig::read(PATH).unwrap_or_else(|error| {
        log::warn!("Failed to read {PATH}: {error}");
        LookupConfig::default()
    })
}

#[cfg(windows)]
fn system_config() -> LookupConfig {
    let adapters = windows::adapters();
    LookupConfig {
        origins: windows::origins(&adapters),
        search: windows::search(
            windows::global_scopes(),
            windows::primary_scope(),
            &adapters,
        ),
        ..LookupConfig::default()
    }
}

#[cfg(windows)]
mod windows {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
    use std::{ptr, slice};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
        GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IF_TYPE_SOFTWARE_LOOPBACK,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsDomain, GetComputerNameExW,
    };

    /// A network adapter that is up and is not a loopback one.
    pub(super) struct SocketOriginView {
        origins: Vec<SocketAddr>,
        ipv4_metric: u32,
        ipv6_metric: u32,
        /// The DNS suffix of the adapter, then its search suffixes.
        scopes: Vec<String>,
    }

    /// The name servers of the adapters, the ones of the adapter with the lowest metric first.
    pub(super) fn origins(adapters: &[SocketOriginView]) -> Vec<SocketAddr> {
        let mut ranked: Vec<(u32, SocketAddr)> = adapters
            .iter()
            .flat_map(|adapter| {
                adapter.origins.iter().map(|&server| {
                    let metric = if server.is_ipv6() {
                        adapter.ipv6_metric
                    } else {
                        adapter.ipv4_metric
                    };
                    (metric, server)
                })
            })
            .collect();
        // The sort is stable, so servers of the same metric keep the order of Windows.
        ranked.sort_by_key(|&(metric, _)| metric);
        let mut origins = Vec::new();
        for (_, server) in ranked {
            if !origins.contains(&server) {
                origins.push(server);
            }
        }
        origins
    }

    /// The search list of the registry, else the primary DNS suffix and the suffixes of the adapters.
    pub(super) fn search(
        list: Option<String>,
        primary: Option<String>,
        adapters: &[SocketOriginView],
    ) -> Vec<String> {
        let mut search = Vec::new();
        for domain in list.iter().flat_map(|list| list.split(',')) {
            add_domain(&mut search, domain);
        }
        if !search.is_empty() {
            return search;
        }
        add_domain(&mut search, primary.as_deref().unwrap_or_default());
        let mut adapters: Vec<&SocketOriginView> = adapters.iter().collect();
        adapters.sort_by_key(|adapter| adapter.ipv4_metric.min(adapter.ipv6_metric));
        for scope in adapters.iter().flat_map(|adapter| &adapter.scopes) {
            add_domain(&mut search, scope);
        }
        search
    }

    fn add_domain(search: &mut Vec<String>, domain: &str) {
        let domain = domain.trim();
        if !domain.is_empty() && !search.iter().any(|known| known == domain) {
            search.push(domain.to_owned());
        }
    }

    /// The `SearchList` of the group policy, else the local one.
    pub(super) fn global_scopes() -> Option<String> {
        const KEYS: [&str; 2] = [
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        ];
        KEYS.iter().find_map(|key| read_label(key, "SearchList"))
    }

    fn read_label(key: &str, value: &str) -> Option<String> {
        let (key, value) = (wide(key), wide(value));
        // The value is read again up to three times if it grows between the calls.
        for _ in 0..3 {
            let mut size: u32 = 0;
            // SAFETY: the key and the value end with a null character, a null buffer only asks for the size
            let status = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut size,
                )
            };
            if status != ERROR_SUCCESS {
                return None;
            }
            let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
            // SAFETY: the buffer is at least `size` bytes long
            match unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ,
                    ptr::null_mut(),
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                )
            } {
                ERROR_SUCCESS => return Some(read_string(&buffer)),
                ERROR_MORE_DATA => continue,
                _ => return None,
            }
        }
        None
    }

    /// The primary DNS suffix of the computer.
    pub(super) fn primary_scope() -> Option<String> {
        // A DNS name has at most 255 characters.
        let mut buffer = [0u16; 256];
        let mut size = buffer.len() as u32;
        // SAFETY: the buffer holds `size` characters
        let read =
            unsafe { GetComputerNameExW(ComputerNameDnsDomain, buffer.as_mut_ptr(), &mut size) };
        (read != 0).then(|| read_string(&buffer))
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn read_string(wide: &[u16]) -> String {
        let end = wide
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(wide.len());
        String::from_utf16_lossy(&wide[..end])
    }

    pub(super) fn adapters() -> Vec<SocketOriginView> {
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME;
        // The size that Microsoft recommends for the first call of `GetAdaptersAddresses`.
        let mut size: u32 = 15 * 1024;
        let mut buffer: Vec<u64> = Vec::new();
        // The buffer is made bigger up to three times if the adapters do not fit in it.
        for _ in 0..3 {
            buffer.resize((size as usize).div_ceil(8), 0);
            let adapters = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: the buffer is at least `size` bytes long and aligned for the adapters
            match unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    ptr::null(),
                    adapters,
                    &mut size,
                )
            } {
                // SAFETY: the buffer has the list of adapters now, and lives as long as the list is read
                ERROR_SUCCESS => return unsafe { collect(adapters) },
                ERROR_BUFFER_OVERFLOW => continue,
                _ => break,
            }
        }
        Vec::new()
    }

    unsafe fn collect(mut adapter: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<SocketOriginView> {
        let mut adapters = Vec::new();
        // SAFETY: the adapter is null or points to an entry of the list, which the caller keeps alive
        while let Some(current) = unsafe { adapter.as_ref() } {
            if current.OperStatus == IfOperStatusUp && current.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                adapters.push(SocketOriginView {
                    // SAFETY: the adapter is an entry of the list, so are its servers
                    origins: unsafe { dns_servers_of(current) },
                    ipv4_metric: current.Ipv4Metric,
                    ipv6_metric: current.Ipv6Metric,
                    // SAFETY: the adapter is an entry of the list, so are its suffixes
                    scopes: unsafe { scopes_of(current) },
                });
            }
            adapter = current.Next;
        }
        adapters
    }

    unsafe fn scopes_of(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Vec<String> {
        let mut scopes = Vec::new();
        let suffix = adapter.DnsSuffix;
        if !suffix.is_null() {
            // SAFETY: the suffix is a string that ends with a null character
            let length = (0..)
                .take_while(|&index| unsafe { *suffix.add(index) } != 0)
                .count();
            // SAFETY: the suffix has `length` characters before the null character
            let units = unsafe { slice::from_raw_parts(suffix, length) };
            scopes.push(String::from_utf16_lossy(units));
        }
        let mut entry = adapter.FirstDnsSuffix;
        // SAFETY: the entry is null or points to an entry of the list of the adapter
        while let Some(current) = unsafe { entry.as_ref() } {
            scopes.push(read_string(&current.String));
            entry = current.Next;
        }
        scopes
    }

    unsafe fn dns_servers_of(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Vec<SocketAddr> {
        let mut servers = Vec::new();
        let mut server = adapter.FirstDnsServerAddress;
        // SAFETY: the server is null or points to an entry of the list of the adapter
        while let Some(entry) = unsafe { server.as_ref() } {
            // SAFETY: the address of an entry is null or points to a socket address of the list
            let address = unsafe { socket_address(entry.Address.lpSockaddr) };
            servers.extend(address.filter(|address| !is_placeholder(address)));
            server = entry.Next;
        }
        servers
    }

    unsafe fn socket_address(address: *const SOCKADDR) -> Option<SocketAddr> {
        // SAFETY: the address is null or points to a socket address
        match unsafe { address.as_ref() }?.sa_family {
            AF_INET => {
                // SAFETY: the family says the address is an IPv4 one
                let address = unsafe { &*address.cast::<SOCKADDR_IN>() };
                // SAFETY: every variant of the union is the same four bytes
                let octets = unsafe { address.sin_addr.S_un.S_addr }.to_ne_bytes();
                Some(SocketAddr::new(
                    Ipv4Addr::from(octets).into(),
                    super::DNS_PORT,
                ))
            }
            AF_INET6 => {
                // SAFETY: the family says the address is an IPv6 one
                let address = unsafe { &*address.cast::<SOCKADDR_IN6>() };
                // SAFETY: every variant of the union is the same sixteen bytes
                let octets = unsafe { address.sin6_addr.u.Byte };
                // SAFETY: every variant of the union is the same four bytes
                let scope = unsafe { address.Anonymous.sin6_scope_id };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    super::DNS_PORT,
                    0,
                    scope,
                )))
            }
            _ => None,
        }
    }

    fn is_placeholder(address: &SocketAddr) -> bool {
        matches!(address, SocketAddr::V6(address) if address.ip().segments()[0] & 0xffc0 == 0xfec0)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn adapter(origins: &[&str], metrics: (u32, u32), scopes: &[&str]) -> SocketOriginView {
            SocketOriginView {
                origins: origins
                    .iter()
                    .map(|origin| origin.parse().unwrap())
                    .collect(),
                ipv4_metric: metrics.0,
                ipv6_metric: metrics.1,
                scopes: scopes.iter().map(|&scope| scope.to_owned()).collect(),
            }
        }

        #[test]
        fn origins_by_metric() {
            let adapters = [
                adapter(&["192.0.2.1:53", "[2001:db8::1]:53"], (50, 5), &[]),
                adapter(&["192.0.2.2:53", "192.0.2.3:53"], (10, 10), &[]),
                adapter(&["192.0.2.2:53", "192.0.2.4:53"], (10, 10), &[]),
            ];
            let origins: Vec<String> = origins(&adapters).iter().map(ToString::to_string).collect();
            assert_eq!(
                origins,
                [
                    "[2001:db8::1]:53",
                    "192.0.2.2:53",
                    "192.0.2.3:53",
                    "192.0.2.4:53",
                    "192.0.2.1:53"
                ]
            );
        }

        #[test]
        fn global_scopes_first() {
            let adapters = [adapter(&[], (1, 1), &["corp.example"])];
            let list = Some(" a.example, b.example,,a.example ".to_owned());
            let primary = Some("primary.example".to_owned());
            assert_eq!(search(list, primary, &adapters), ["a.example", "b.example"]);
        }

        #[test]
        fn search_from_scopes() {
            let adapters = [
                adapter(&[], (20, 20), &["slow.example", "shared.example"]),
                adapter(&[], (30, 5), &["fast.example", "shared.example"]),
                adapter(&[], (1, 1), &[""]),
            ];
            let primary = Some("primary.example".to_owned());
            assert_eq!(
                search(Some(" , ".to_owned()), primary, &adapters),
                [
                    "primary.example",
                    "fast.example",
                    "shared.example",
                    "slow.example"
                ]
            );
            assert!(search(None, None, &[]).is_empty());
        }

        #[test]
        fn system_lookup() {
            let adapters = adapters();
            origins(&adapters);
            search(global_scopes(), primary_scope(), &adapters);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    const FILE: &str = "\
# generated by NetworkManager
; another comment
search lan.example
nameserver 192.0.2.1
nameserver 2001:db8::1   # trailing words are ignored
nameserver fe80::1%2
nameserver fe80::2%eth0
nameserver not-an-address
nameserver
sortlist 130.155.160.0/255.255.240.0
options ndots:2 timeout:3
options attempts:4 rotate edns0 timeout:soon
";

    #[test]
    fn origins_in_order() {
        let config = LookupConfig::parse(FILE);
        assert_eq!(
            config.origins,
            [
                address("192.0.2.1:53"),
                address("[2001:db8::1]:53"),
                address("[fe80::1%2]:53"),
            ]
        );
    }

    #[test]
    fn reads_every_options_line() {
        let config = LookupConfig::parse(FILE);
        assert_eq!(config.ndots, 2);
        assert_eq!(config.timeout, Duration::from_secs(3));
        assert_eq!(config.attempts, 4);
        assert!(config.rotate);
        assert_eq!(config.search, ["lan.example"]);
    }

    #[test]
    fn defaults() {
        let config = LookupConfig::parse("# nothing\n");
        assert_eq!(config, LookupConfig::default());
        assert_eq!(
            (config.ndots, config.timeout, config.attempts, config.rotate),
            (1, Duration::from_secs(5), 2, false)
        );
        assert!(config.origins.is_empty() && config.search.is_empty());
    }

    #[test]
    fn last_search_wins() {
        let search = |content| LookupConfig::parse(content).search;
        assert_eq!(
            search("search a.example b.example\n"),
            ["a.example", "b.example"]
        );
        assert_eq!(
            search("search a.example\nsearch b.example c.example\n"),
            ["b.example", "c.example"]
        );
        assert_eq!(search("domain a.example\n"), ["a.example"]);
        assert_eq!(
            search("search a.example\ndomain b.example\n"),
            ["b.example"]
        );
        assert_eq!(
            search("domain b.example\nsearch a.example\n"),
            ["a.example"]
        );
        assert!(search("domain\n").is_empty());
    }

    #[test]
    fn res_options() {
        let mut config = LookupConfig::parse("options ndots:2 attempts:3\n");
        config.apply_options("ndots:5 rotate".split_whitespace());
        assert_eq!((config.ndots, config.attempts, config.rotate), (5, 3, true));
    }

    #[test]
    fn limits_of_options() {
        let config = LookupConfig::parse("options ndots:99 timeout:0 attempts:0\n");
        assert_eq!(
            (config.ndots, config.timeout, config.attempts),
            (15, Duration::from_secs(1), 1)
        );
        let config = LookupConfig::parse("options timeout:99 attempts:99\n");
        assert_eq!(
            (config.timeout, config.attempts),
            (Duration::from_secs(30), 5)
        );
    }
}
