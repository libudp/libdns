/*
 * Copyright 2026 Ada Morgan, John Regan and the libdns contributors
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
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

pub(crate) const DNS_PORT: u16 = 53;

/// The lookup configuration: the origins and the search domains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupConfig {
    /// The addresses of the name servers.
    pub origins: Vec<SocketAddr>,
    /// The search list for host name lookup.
    pub search: Vec<String>,
    /// The number of dots which must appear in a name before an initial absolute query will be made.
    pub ndots: u32,
}

impl Default for LookupConfig {
    fn default() -> Self {
        Self {
            origins: Vec::new(),
            search: Vec::new(),
            ndots: 1,
        }
    }
}

impl LookupConfig {
    /// Creates the [`LookupConfig`] that is used by default, which asks public name servers.
    pub fn system() -> Self {
        Self {
            origins: public_origins(LookupPolicy::detect()),
            ..Self::default()
        }
    }
}

fn public_origins(policy: LookupPolicy) -> Vec<SocketAddr> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_name_servers() {
        let config = LookupConfig::system();
        assert_eq!(config.origins.len(), 2);
        assert!(
            config
                .origins
                .iter()
                .all(|origin| origin.port() == DNS_PORT)
        );
        assert!(config.search.is_empty());
        assert_eq!(config.ndots, 1);
    }
}
