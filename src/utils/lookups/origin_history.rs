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
use crate::entities::message::Message;
use crate::entities::record::{RData, Record};
use crate::utils::cache::address_cache_view::AddressCacheView;
use crate::utils::cache::origin_cache_view::OriginCacheView;
use crate::utils::config::lookup_config::DNS_PORT;
use crate::utils::name::{is_subdomain, qualified};
use std::time::Duration;

pub(crate) struct OriginHistory {
    name: String,
    entries: Vec<Entry>,
    owner: Option<String>,
}

impl OriginHistory {
    pub(crate) fn new(name: &str) -> Self {
        Self {
            name: qualified(name),
            entries: Vec::new(),
            owner: None,
        }
    }

    pub(crate) fn set_owner(&mut self, zone: &str) {
        self.owner = Some(qualified(zone));
    }

    pub(crate) fn owner(&self) -> Option<&str> {
        self.entries.first().map(|entry| entry.zone.as_str())
    }

    pub(crate) fn on_authority(&mut self, record: &Record) {
        let RData::Ns(target) = &record.rdata else {
            return;
        };
        let zone = qualified(&record.name);
        if !is_subdomain(&self.name, &zone) {
            return;
        }

        let depth = zone.matches('.').count();
        let mut deeper = false;
        if let Some(first) = self.entries.first() {
            deeper = first.depth > depth;
        }
        if deeper {
            return;
        }

        let entry = Entry {
            depth,
            ttl: ttl(record),
            zone,
            target: target.clone(),
            copied: false,
            address: None,
        };
        let mut closer = true;
        if let Some(first) = self.entries.first() {
            closer = first.depth < depth;
        }
        if closer {
            self.entries.clear();
        }
        self.entries.push(entry);
    }

    pub(crate) fn update_address(&mut self, record: &Record, origin_cache: &OriginCacheView) {
        let address = match record.address() {
            Some(address) => address,
            None => return,
        };
        let trusted = match &self.owner {
            Some(zone) => is_subdomain(&record.name, zone),
            None => false,
        };
        let index = self.entries.iter().position(|entry| {
            entry.target.eq_ignore_ascii_case(&record.name)
                && (trusted || is_subdomain(&record.name, &entry.zone))
        });
        if index.is_none() {
            return;
        }
        let mut index = index.unwrap();

        let mut entry = self.entries[index].clone();
        if entry.address.is_some() {
            while index + 1 < self.entries.len() && self.entries[index + 1].copied {
                index += 1;
            }
            entry = self.entries[index].copy();
            index += 1;
            self.entries.insert(index, entry.clone());
        }

        let origin = InetSocketAddress::create_resolved(record.name.clone(), address, DNS_PORT);
        let entry = entry.with_address(origin, ttl(record));
        self.entries[index] = entry.clone();
        self.cache(&entry, origin_cache);
    }

    pub(crate) fn finish(
        &mut self,
        address_cache: &AddressCacheView,
        origin_cache: &OriginCacheView,
    ) {
        let mut index = 0;
        while index < self.entries.len() {
            if self.entries[index].address.is_none() {
                let unresolved = InetSocketAddress::create_unresolved(
                    self.entries[index].target.clone(),
                    DNS_PORT,
                );
                let ttl = self.entries[index].ttl;
                let entry = self.entries[index].with_address(unresolved, ttl);
                self.entries[index] = entry.clone();
                self.cache(&entry, origin_cache);

                let nodes = address_cache.elements_by_name(&entry.target, &[]);
                index = self.expand(index, &nodes);
            }
            index += 1;
        }
    }

    fn expand(&mut self, mut index: usize, nodes: &[crate::CacheNode]) -> usize {
        let first = match nodes.first() {
            Some(node) => node.address(),
            None => None,
        };
        if first.is_none() {
            return index;
        }
        let address = first.unwrap();

        let target = self.entries[index].target.clone();
        let origin =
            |address| InetSocketAddress::create_resolved(target.clone(), address, DNS_PORT);
        let mut entry = self.entries[index].with_address(origin(address), Duration::MAX);
        self.entries[index] = entry.clone();

        for node in &nodes[1..] {
            if let Some(address) = node.address() {
                entry = entry.copy().with_address(origin(address), Duration::MAX);
                index += 1;
                self.entries.insert(index, entry.clone());
            }
        }
        index
    }

    fn cache(&self, entry: &Entry, origin_cache: &OriginCacheView) {
        // A server may only give the name servers of its own zone or below, RFC 2181, section 5.4.1.
        let zone = self.owner.as_deref().unwrap_or(&self.name);
        let skipped = entry.depth == 1 || !is_subdomain(&entry.zone, zone);
        if skipped {
            return;
        }
        if let Some(address) = &entry.address {
            origin_cache.cache(&entry.zone, address.clone(), entry.ttl);
        }
    }

    pub(crate) fn parse(name: &str, response: &Message) -> Option<Self> {
        let mut history = Self::new(name);
        for record in &response.authority {
            history.on_authority(record);
        }
        (!history.is_empty()).then_some(history)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn history(&self) -> Vec<InetSocketAddress> {
        let mut origins = Vec::new();
        for entry in &self.entries {
            if let Some(address) = &entry.address {
                origins.push(address.clone());
            }
        }
        origins
    }
}

fn ttl(record: &Record) -> Duration {
    Duration::from_secs(u64::from(record.ttl))
}

#[derive(Clone)]
struct Entry {
    depth: usize,
    ttl: Duration,
    zone: String,
    target: String,
    copied: bool,
    address: Option<InetSocketAddress>,
}

impl Entry {
    fn copy(&self) -> Self {
        Self {
            copied: true,
            address: None,
            ..self.clone()
        }
    }

    fn with_address(&self, address: InetSocketAddress, ttl: Duration) -> Self {
        debug_assert!(
            self.address
                .as_ref()
                .is_none_or(InetSocketAddress::is_unresolved),
            "the address is resolved"
        );
        Self {
            address: Some(address),
            ttl: self.ttl.min(ttl),
            ..self.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::class_code::ClassCode;
    use crate::entities::record_type::RecordType;
    use std::net::IpAddr;
    use std::time::Instant;

    const SECOND: Duration = Duration::from_secs(1);

    fn ns(zone: &str, target: &str) -> Record {
        let rdata = RData::Ns(target.to_owned());
        Record {
            name: zone.to_owned(),
            rrtype: RecordType::NS,
            rrclass: ClassCode::IN,
            ttl: 60,
            rdata,
        }
    }

    fn a(name: &str, ttl: u32, last: u8) -> Record {
        let rdata = RData::A([1, 2, 3, last].into());
        Record {
            name: name.to_owned(),
            rrtype: RecordType::A,
            rrclass: ClassCode::IN,
            ttl,
            rdata,
        }
    }

    fn address(last: u8) -> InetSocketAddress {
        InetSocketAddress::new(IpAddr::from([1, 2, 3, last]), 53)
    }

    fn unresolved(host: &str) -> InetSocketAddress {
        InetSocketAddress::create_unresolved(host, 53)
    }

    fn caches() -> (AddressCacheView, OriginCacheView) {
        let ages = (Duration::ZERO, Duration::from_secs(1000));
        (
            AddressCacheView::new(ages.0, ages.1, Duration::ZERO).unwrap(),
            OriginCacheView::new(ages.0, ages.1).unwrap(),
        )
    }

    fn cached(cache: &OriginCacheView, name: &str, seconds: u64) -> Vec<InetSocketAddress> {
        cache.elements_by_name_at(name, Instant::now() + Duration::from_secs(seconds))
    }

    mod parsing {
        use super::*;

        #[test]
        fn from_authority_section() {
            let response = |records| Message {
                authority: records,
                ..Message::default()
            };

            let found = response(vec![
                ns("com.", "a.gtld.net."),
                ns("example.com.", "ns1.example.com."),
            ]);
            let history = OriginHistory::parse("www.example.com.", &found).unwrap();
            assert!(!history.is_empty());

            assert!(OriginHistory::parse("www.example.com.", &response(vec![])).is_none());
            let other = response(vec![
                ns("example.org.", "ns1.example.org."),
                a("example.com.", 60, 4),
            ]);
            assert!(OriginHistory::parse("www.example.com.", &other).is_none());
        }

        #[test]
        fn closest_zone_wins() {
            let (addresses, origins) = caches();
            let mut history = OriginHistory::new("www.example.com.");
            history.on_authority(&ns("com.", "a.gtld.net."));
            history.on_authority(&ns("example.com.", "ns1.example.com."));
            history.on_authority(&ns("example.com.", "ns2.example.com."));
            history.on_authority(&ns("com.", "b.gtld.net."));
            history.finish(&addresses, &origins);

            let retrieved = history.history();
            assert_eq!(retrieved.len(), 2);
            assert_eq!(retrieved[0].host_string(), "ns1.example.com.");
            assert_eq!(retrieved[1].host_string(), "ns2.example.com.");
            assert!(retrieved[0].is_unresolved());
        }

        #[test]
        fn zones_of_name() {
            let cases = [
                (".", false),
                ("com.", false),
                ("example.com.", false),
                ("Example.COM.", false),
                ("www.example.com.", false),
                ("ample.com.", true),
                ("e.com.", true),
                ("ww.example.com.", true),
                ("sub.www.example.com.", true),
                ("example.org.", true),
            ];
            for (zone, empty) in cases {
                let mut history = OriginHistory::new("WWW.Example.COM.");
                history.on_authority(&ns(zone, "ns1.example.net."));
                assert_eq!(history.is_empty(), empty, "{zone}");
            }
        }
    }

    mod addresses {
        use super::*;

        #[test]
        fn addresses_of_zone_servers() {
            let cases = [
                (".", "a.root-servers.net.", true),
                ("com.", "a.gtld.com.", true),
                ("example.com.", "example.com.", true),
                ("example.com.", "ns1.example.com.", true),
                ("example.com.", "NS1.Example.COM.", true),
                ("example.com.", "ns1.other.test.", false),
                ("example.com.", "ns1.ample.com.", false),
                ("example.com.", "ns1.com.", false),
                ("com.", "a.gtld.net.", false),
            ];
            for (zone, target, resolved) in cases {
                let (addresses, origins) = caches();
                let mut history = OriginHistory::new("www.example.com.");
                history.on_authority(&ns(zone, target));
                history.update_address(&a(target, 30, 4), &origins);
                history.finish(&addresses, &origins);

                let expected = if resolved {
                    address(4)
                } else {
                    unresolved(target)
                };
                assert_eq!(history.history(), [expected], "{zone} {target}");
            }
        }

        #[test]
        fn trusts_in_zone_glue() {
            let cases = [
                (None, false),
                (Some("."), true),
                (Some("net."), true),
                (Some("com."), false),
                (Some("org."), false),
            ];
            for (owner, resolved) in cases {
                let (addresses, origins) = caches();
                let mut history = OriginHistory::new("www.example.com.");
                if let Some(zone) = owner {
                    history.set_owner(zone);
                }
                history.on_authority(&ns("com.", "a.gtld.net."));
                history.update_address(&a("a.gtld.net.", 30, 4), &origins);
                history.finish(&addresses, &origins);

                let expected = if resolved {
                    address(4)
                } else {
                    unresolved("a.gtld.net.")
                };
                assert_eq!(history.history(), [expected], "{owner:?}");
            }
        }

        #[test]
        fn origin_per_address() {
            let (_, origins) = caches();
            let mut history = OriginHistory::new("example.com.");
            history.on_authority(&ns("example.com.", "ns1.example.com."));
            history.on_authority(&ns("example.com.", "ns2.example.com."));
            history.update_address(&a("ns1.example.com.", 30, 4), &origins);
            history.update_address(&a("ns1.example.com.", 10, 5), &origins);
            history.update_address(&a("unknown.example.com.", 10, 6), &origins);

            assert!(!history.is_empty());
            assert_eq!(history.history(), [address(4), address(5)]);

            assert_eq!(cached(&origins, "example.com.", 5), [address(5)]);
            assert!(cached(&origins, "example.com.", 15).is_empty());
        }

        #[test]
        fn addresses_from_cache() {
            let (addresses, origins) = caches();
            let host = "ns1.example.com.";
            for last in [4, 5] {
                addresses.cache(host, &[], IpAddr::from([1, 2, 3, last]), 60 * SECOND);
            }

            let mut history = OriginHistory::new("example.com.");
            history.on_authority(&ns("example.com.", host));
            history.finish(&addresses, &origins);

            assert_eq!(history.history(), [address(4), address(5)]);
            assert_eq!(cached(&origins, "example.com.", 30), [unresolved(host)]);
        }

        #[test]
        fn unresolved_if_failure_cached() {
            let (_, origins) = caches();
            let ages = (
                Duration::ZERO,
                Duration::from_secs(1000),
                Duration::from_secs(1000),
            );
            let addresses = AddressCacheView::new(ages.0, ages.1, ages.2).unwrap();
            addresses.cache_failure(
                "ns1.example.com.",
                &[],
                &std::io::Error::from(std::io::ErrorKind::NotFound),
                60 * SECOND,
            );

            let mut history = OriginHistory::new("example.com.");
            history.on_authority(&ns("example.com.", "ns1.example.com."));
            history.finish(&addresses, &origins);
            assert_eq!(history.history(), [unresolved("ns1.example.com.")]);
        }
    }

    mod caching {
        use super::*;

        #[test]
        fn caches_unresolved_foreign_server() {
            let (addresses, origins) = caches();
            let mut history = OriginHistory::new("example.com.");
            history.on_authority(&ns("example.com.", "ns1.other.test."));
            history.update_address(&a("ns1.other.test.", 30, 4), &origins);
            history.finish(&addresses, &origins);

            assert_eq!(
                cached(&origins, "example.com.", 30),
                [unresolved("ns1.other.test.")]
            );
            assert!(cached(&origins, "example.com.", 90).is_empty());
        }

        #[test]
        fn skips_zone_above_name() {
            let (addresses, origins) = caches();
            let mut history = OriginHistory::new("www.example.com.");
            history.on_authority(&ns("example.com.", "ns1.example.com."));
            history.update_address(&a("ns1.example.com.", 30, 4), &origins);
            history.finish(&addresses, &origins);

            assert_eq!(history.history().len(), 1);
            assert!(cached(&origins, "example.com.", 0).is_empty());
            assert!(cached(&origins, "www.example.com.", 0).is_empty());
        }

        #[test]
        fn zone_of_owner() {
            let cases = [
                (".", true),
                ("com.", true),
                ("example.com.", true),
                ("sub.example.com.", false),
                ("org.", false),
            ];
            for (owner, expected) in cases {
                let (addresses, origins) = caches();
                let mut history = OriginHistory::new("www.sub.example.com.");
                history.set_owner(owner);
                history.on_authority(&ns("example.com.", "ns1.example.com."));
                history.update_address(&a("ns1.example.com.", 30, 4), &origins);
                history.finish(&addresses, &origins);

                let cached = cached(&origins, "example.com.", 0);
                assert_eq!(!cached.is_empty(), expected, "{owner}");
            }
        }
    }
}
