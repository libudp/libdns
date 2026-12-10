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

use crate::entities::record::Record;
use crate::utils::cache::read_write_lock_cache::{MAX_CACHE_TTL, ReadWriteLockCache, clamp};
use crate::utils::name;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use std::{fmt, io};

/// View on the cache of the addresses and the failed lookups of a host.
pub struct AddressCacheView {
    cache: ReadWriteLockCache<CacheNode>,
    min_ttl: Duration,
    max_ttl: Duration,
    negative_ttl: Duration,
}

impl AddressCacheView {
    /// Creates an [`AddressCacheView`] with the minimal and maximal time an address is cached, and the maximal time
    /// a failure is cached.
    ///
    /// # Errors
    ///
    /// Returns an error if the minimal time is bigger than the maximal time.
    pub fn new(min_ttl: Duration, max_ttl: Duration, negative_ttl: Duration) -> io::Result<Self> {
        if min_ttl > max_ttl {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Min TTL may not be bigger than max TTL",
            ));
        }
        Ok(Self {
            cache: ReadWriteLockCache::new(
                |node| node.address().is_none(),
                |node, other| node == other,
            ),
            min_ttl: min_ttl.min(MAX_CACHE_TTL),
            max_ttl: max_ttl.min(MAX_CACHE_TTL),
            negative_ttl: negative_ttl.min(MAX_CACHE_TTL),
        })
    }

    pub(crate) fn elements_by_name_at(
        &self,
        name: &str,
        additional_records: &[Record],
        now: Instant,
    ) -> Vec<CacheNode> {
        if additional_records.is_empty() {
            self.cache.get(&name::normalize(name), now)
        } else {
            Vec::new()
        }
    }

    pub(crate) fn cache_at(
        &self,
        name: &str,
        additional_records: &[Record],
        address: IpAddr,
        ttl: Duration,
        now: Instant,
    ) -> CacheNode {
        let node = CacheNode::with_address(name, address);
        if !self.max_ttl.is_zero() && additional_records.is_empty() {
            let ttl = clamp(ttl, self.min_ttl, self.max_ttl);
            self.cache
                .put(&name::normalize(name), node.clone(), false, ttl, now);
        }
        node
    }

    pub(crate) fn cache_failure_at(
        &self,
        name: &str,
        additional_records: &[Record],
        cause: &io::Error,
        ttl: Duration,
        now: Instant,
    ) -> CacheNode {
        let ttl = clamp(ttl, Duration::ZERO, self.negative_ttl);
        self.put_failure(name, additional_records, cause, ttl, now)
    }

    /// Caches a failure that is not a negative answer for the provided time, the negative TTL does not apply.
    pub(crate) fn cache_failure_for(
        &self,
        name: &str,
        additional_records: &[Record],
        cause: &io::Error,
        ttl: Duration,
    ) -> CacheNode {
        let ttl = ttl.min(MAX_CACHE_TTL);
        self.put_failure(name, additional_records, cause, ttl, Instant::now())
    }

    fn put_failure(
        &self,
        name: &str,
        additional_records: &[Record],
        cause: &io::Error,
        ttl: Duration,
        now: Instant,
    ) -> CacheNode {
        let node = CacheNode::with_failure(name, cause);
        if !ttl.is_zero() && additional_records.is_empty() {
            self.cache
                .put(&name::normalize(name), node.clone(), false, ttl, now);
        }
        node
    }
}

impl AddressCacheView {
    /// Creates an immutable list of all elements matching the given name.
    ///
    /// Lookups with additional records are not cached, the list is empty for them.
    pub fn elements_by_name(&self, name: &str, additional_records: &[Record]) -> Vec<CacheNode> {
        self.elements_by_name_at(name, additional_records, Instant::now())
    }

    pub(crate) fn elements_by_name_with<R>(
        &self,
        name: &str,
        additional_records: &[Record],
        read: impl FnOnce(&[CacheNode]) -> R,
    ) -> R {
        if additional_records.is_empty() {
            self.cache
                .read(&name::normalize(name), Instant::now(), read)
        } else {
            read(&[])
        }
    }

    /// Removes all elements matching the given name and returns them.
    pub fn remove(&self, name: &str) -> Vec<CacheNode> {
        self.cache.remove(&name::normalize(name), Instant::now())
    }

    /// Caches the provided address for the given name and time.
    pub fn cache(
        &self,
        name: &str,
        additional_records: &[Record],
        address: IpAddr,
        ttl: Duration,
    ) -> CacheNode {
        self.cache_at(name, additional_records, address, ttl, Instant::now())
    }

    /// Caches the failure of a lookup for the given name and time. This replaces the addresses of the name.
    pub fn cache_failure(
        &self,
        name: &str,
        additional_records: &[Record],
        cause: &io::Error,
        ttl: Duration,
    ) -> CacheNode {
        self.cache_failure_at(name, additional_records, cause, ttl, Instant::now())
    }

    /// Creates an immutable snapshot of the current cache state.
    pub fn to_vec(&self) -> Vec<CacheNode> {
        self.cache.to_vec(Instant::now())
    }

    /// The current size of this cache.
    pub fn len(&self) -> usize {
        self.cache.len(Instant::now())
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty(Instant::now())
    }

    /// Removes all elements of this cache.
    pub fn clear(&self) {
        self.cache.clear();
    }
}

impl fmt::Debug for AddressCacheView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressCacheView")
            .field("min_ttl", &self.min_ttl)
            .field("max_ttl", &self.max_ttl)
            .field("negative_ttl", &self.negative_ttl)
            .field("len", &self.len())
            .finish()
    }
}

/// An entry of the [`AddressCacheView`], either an address or the failure of a lookup.
#[derive(Clone)]
pub struct CacheNode {
    name: String,
    address: Option<IpAddr>,
    failure: Option<Failure>,
}

#[derive(Clone, PartialEq, Eq)]
struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl CacheNode {
    pub(crate) fn with_address(name: &str, address: IpAddr) -> Self {
        Self {
            name: name.to_owned(),
            address: Some(address),
            failure: None,
        }
    }

    pub(crate) fn with_failure(name: &str, cause: &io::Error) -> Self {
        let failure = Failure {
            kind: cause.kind(),
            message: cause.to_string(),
        };
        Self {
            name: name.to_owned(),
            address: None,
            failure: Some(failure),
        }
    }

    /// The name this entry was cached for.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The address, or `None` if this entry is a failure.
    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// The failure, or `None` if this entry is an address.
    pub fn error(&self) -> Option<io::Error> {
        self.failure
            .as_ref()
            .map(|failure| io::Error::new(failure.kind, failure.message.clone()))
    }
}

impl PartialEq for CacheNode {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.failure == other.failure
    }
}

impl Eq for CacheNode {}

impl fmt::Debug for CacheNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut node = f.debug_struct("CacheNode");
        node.field("name", &self.name);
        match (&self.address, &self.failure) {
            (Some(address), _) => node.field("address", address),
            (None, Some(failure)) => node.field(
                "cause",
                &format_args!("{:?}: {}", failure.kind, failure.message),
            ),
            (None, None) => &mut node,
        };
        node.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::class_code::ClassCode;
    use crate::entities::record::RData;
    use crate::entities::record_type::RecordType;
    use crate::utils::testing::ip;
    use bytes::Bytes;

    const SECOND: Duration = Duration::from_secs(1);

    fn cache(min: u64, max: u64, failure: u64) -> AddressCacheView {
        let secs = Duration::from_secs;
        AddressCacheView::new(secs(min), secs(max), secs(failure)).unwrap()
    }

    fn addresses(nodes: &[CacheNode]) -> Vec<IpAddr> {
        nodes.iter().map(|node| node.address().unwrap()).collect()
    }

    fn unknown() -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, "unknown host")
    }

    fn record() -> Record {
        Record {
            name: ".".into(),
            rrtype: RecordType::OPT,
            rrclass: ClassCode::from_code(512),
            ttl: 0,
            rdata: RData::Unknown(Bytes::new()),
        }
    }

    mod ttl {
        use super::*;

        #[test]
        fn expires() {
            let (cache, start) = (cache(0, 100, 0), Instant::now());
            cache.cache_at("example.com", &[], ip("192.0.2.1"), 10 * SECOND, start);
            cache.cache_at("example.com", &[], ip("192.0.2.2"), 10 * SECOND, start);
            assert_eq!(
                cache
                    .elements_by_name_at("example.com", &[], start + 9 * SECOND)
                    .len(),
                2
            );
            assert!(
                cache
                    .elements_by_name_at("example.com", &[], start + 10 * SECOND)
                    .is_empty()
            );
        }

        #[test]
        fn clamps_ttl() {
            let start = Instant::now();
            let min = cache(10, 100, 0);
            min.cache_at("a.", &[], ip("192.0.2.1"), 3 * SECOND, start);
            assert_eq!(
                min.elements_by_name_at("a.", &[], start + 9 * SECOND).len(),
                1
            );
            assert!(
                min.elements_by_name_at("a.", &[], start + 10 * SECOND)
                    .is_empty()
            );

            let max = cache(0, 100, 0);
            max.cache_at("a.", &[], ip("192.0.2.1"), 1000 * SECOND, start);
            assert_eq!(
                max.elements_by_name_at("a.", &[], start + 99 * SECOND)
                    .len(),
                1
            );
            assert!(
                max.elements_by_name_at("a.", &[], start + 100 * SECOND)
                    .is_empty()
            );
        }

        #[test]
        fn min_ttl_over_max() {
            let error = AddressCacheView::new(2 * SECOND, SECOND, SECOND).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }

        #[test]
        fn failure_ttl_is_capped() {
            let start = Instant::now();
            for (ttl, negative_ttl, expires) in [(5, 100, 5), (500, 100, 100), (50, 10, 10)] {
                let cache = cache(20, 1000, negative_ttl);
                cache.cache_failure_at("a.", &[], &unknown(), Duration::from_secs(ttl), start);
                let at = |seconds: u64| {
                    cache
                        .elements_by_name_at("a.", &[], start + Duration::from_secs(seconds))
                        .len()
                };
                assert_eq!(
                    (at(expires - 1), at(expires)),
                    (1, 0),
                    "ttl {ttl}, negative TTL {negative_ttl}"
                );
            }
        }

        #[test]
        fn zero_ttl() {
            let (start, address) = (Instant::now(), ip("192.0.2.1"));
            let no_max = cache(0, 0, 100);
            let node = no_max.cache_at("a.", &[], address, 10 * SECOND, start);
            assert_eq!(node.address(), Some(address));
            assert!(no_max.elements_by_name_at("a.", &[], start).is_empty());

            let no_failure = cache(0, 100, 0);
            let node = no_failure.cache_failure_at("a.", &[], &unknown(), 10 * SECOND, start);
            assert_eq!(node.error().unwrap().kind(), io::ErrorKind::NotFound);
            assert!(no_failure.elements_by_name_at("a.", &[], start).is_empty());
        }
    }

    mod entries {
        use super::*;

        #[test]
        fn keeps_every_address_once() {
            let (cache, start) = (cache(0, 100, 0), Instant::now());
            for address in ["192.0.2.1", "192.0.2.2", "192.0.2.1"] {
                cache.cache_at("a.", &[], ip(address), 10 * SECOND, start);
            }
            assert_eq!(
                addresses(&cache.elements_by_name_at("a.", &[], start)),
                [ip("192.0.2.1"), ip("192.0.2.2")]
            );
        }

        #[test]
        fn failure_and_address_replace_each_other() {
            let (cache, start) = (cache(0, 100, 100), Instant::now());
            cache.cache_at("a.", &[], ip("192.0.2.1"), 10 * SECOND, start);
            cache.cache_at("a.", &[], ip("192.0.2.2"), 10 * SECOND, start);
            cache.cache_failure_at("a.", &[], &unknown(), 10 * SECOND, start);

            let nodes = cache.elements_by_name_at("a.", &[], start);
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].address(), None);
            assert_eq!(nodes[0].error().unwrap().kind(), io::ErrorKind::NotFound);

            cache.cache_at("a.", &[], ip("192.0.2.1"), 10 * SECOND, start);
            let nodes = cache.elements_by_name_at("a.", &[], start);
            assert_eq!(addresses(&nodes), [ip("192.0.2.1")]);
            assert!(nodes[0].error().is_none());
        }

        #[test]
        fn ignores_queries_with_additional_records() {
            let (cache, start) = (cache(0, 100, 100), Instant::now());
            cache.cache_at("a.", &[record()], ip("192.0.2.1"), 10 * SECOND, start);
            cache.cache_failure_at("a.", &[record()], &unknown(), 10 * SECOND, start);
            assert!(cache.elements_by_name_at("a.", &[], start).is_empty());

            cache.cache_at("a.", &[], ip("192.0.2.1"), 10 * SECOND, start);
            assert!(
                cache
                    .elements_by_name_at("a.", &[record()], start)
                    .is_empty()
            );
            assert_eq!(cache.elements_by_name_at("a.", &[], start).len(), 1);
        }

        #[test]
        fn finds_ignoring_case_and_dot() {
            let (cache, start) = (cache(0, 100, 0), Instant::now());
            cache.cache_at("Example.COM.", &[], ip("192.0.2.1"), 10 * SECOND, start);
            assert_eq!(
                cache.elements_by_name_at("example.com", &[], start).len(),
                1
            );
            assert_eq!(
                cache.elements_by_name_at("EXAMPLE.com.", &[], start).len(),
                1
            );
        }

        #[test]
        fn current_time() {
            let cache = cache(0, 100, 100);
            assert!(cache.is_empty());
            cache.cache("a.", &[], ip("192.0.2.1"), 10 * SECOND);
            cache.cache("b.", &[], ip("192.0.2.2"), 10 * SECOND);
            assert_eq!(cache.len(), 2);
            assert_eq!(addresses(&cache.remove("a.")), [ip("192.0.2.1")]);
            assert_eq!(cache.to_vec().len(), 1);
            cache.clear();
            assert!(cache.is_empty());
        }
    }
}
