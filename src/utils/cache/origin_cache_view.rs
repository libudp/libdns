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
use crate::utils::cache::read_write_lock_cache::{MAX_CACHE_TTL, ReadWriteLockCache, clamp};
use crate::utils::name;
use std::cmp::Ordering;
use std::time::{Duration, Instant};
use std::{fmt, io};

/// View on the cache of the origins that a response referred to for a name.
pub struct OriginCacheView {
    cache: ReadWriteLockCache<InetSocketAddress>,
    min_ttl: Duration,
    max_ttl: Duration,
}

impl OriginCacheView {
    /// Creates an [`OriginCacheView`] with the minimal and maximal time an origin is cached.
    ///
    /// # Errors
    ///
    /// Returns an error if the maximal time is zero or the minimal time is bigger than the maximal time.
    pub fn new(min_ttl: Duration, max_ttl: Duration) -> io::Result<Self> {
        if max_ttl.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Max TTL may not be zero",
            ))
        } else if min_ttl > max_ttl {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Min TTL may not be bigger than max TTL",
            ))
        } else {
            Ok(Self {
                cache: ReadWriteLockCache::new(|_| false, is_same_host),
                min_ttl: min_ttl.min(MAX_CACHE_TTL),
                max_ttl: max_ttl.min(MAX_CACHE_TTL),
            })
        }
    }

    /// Sets the comparator that should be used to order the origins of a name.
    ///
    /// Default: the origins are kept in the order they were cached in.
    pub fn set_comparator(
        self,
        comparator: impl Fn(&InetSocketAddress, &InetSocketAddress) -> Ordering + Send + Sync + 'static,
    ) -> Self {
        Self {
            cache: self.cache.set_comparator(comparator),
            ..self
        }
    }

    pub(crate) fn elements_by_name_at(&self, name: &str, now: Instant) -> Vec<InetSocketAddress> {
        self.cache.get(&name::normalize(name), now)
    }

    pub(crate) fn cache_at(
        &self,
        name: &str,
        address: InetSocketAddress,
        ttl: Duration,
        now: Instant,
    ) {
        if address.host_string().is_empty() {
            return;
        }

        let ttl = clamp(ttl, self.min_ttl, self.max_ttl);
        let skip = |origins: &[InetSocketAddress]| {
            address.is_unresolved()
                && origins
                    .iter()
                    .any(|origin| !origin.is_unresolved() && is_same_host(&address, origin))
        };
        self.cache.merge(
            &name::normalize(name),
            address.clone(),
            false,
            ttl,
            now,
            skip,
        );
    }
}

fn is_same_host(address: &InetSocketAddress, other: &InetSocketAddress) -> bool {
    address
        .host_string()
        .eq_ignore_ascii_case(&other.host_string())
}

impl OriginCacheView {
    /// Creates an immutable list of all origins matching the given name.
    pub fn elements_by_name(&self, name: &str) -> Vec<InetSocketAddress> {
        self.elements_by_name_at(name, Instant::now())
    }

    /// Caches the provided origin for the given name and time.
    ///
    /// An origin with the same hostname is replaced, unless the provided origin is unresolved and the cached one is
    /// not.
    pub fn cache(&self, name: &str, address: InetSocketAddress, ttl: Duration) {
        self.cache_at(name, address, ttl, Instant::now());
    }

    /// Removes all origins matching the given name. Returns whether any was cached.
    pub fn remove(&self, name: &str) -> bool {
        !self
            .cache
            .remove(&name::normalize(name), Instant::now())
            .is_empty()
    }

    /// Removes all elements of this cache.
    pub fn clear(&self) {
        self.cache.clear();
    }
}

impl fmt::Debug for OriginCacheView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginCacheView")
            .field("min_ttl", &self.min_ttl)
            .field("max_ttl", &self.max_ttl)
            .field("len", &self.cache.len(Instant::now()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::lookups::lookup_policy::LookupPolicy;
    use crate::utils::testing::ip;

    const SECOND: Duration = Duration::from_secs(1);

    fn host(host: &str, address: &str) -> InetSocketAddress {
        InetSocketAddress::create_resolved(host, ip(address), 53)
    }

    fn cache(min: u64, max: u64) -> OriginCacheView {
        OriginCacheView::new(Duration::from_secs(min), Duration::from_secs(max)).unwrap()
    }

    fn unresolved() -> InetSocketAddress {
        InetSocketAddress::create_unresolved("ns1", 53)
    }

    fn unresolved_named(host: &str) -> InetSocketAddress {
        InetSocketAddress::create_unresolved(host, 53)
    }

    mod ttl {
        use super::*;

        #[test]
        fn expires_by_name() {
            let (cache, start) = (cache(0, 100_000), Instant::now());
            cache.cache_at("example.com", host("ns1", "10.0.0.1"), SECOND, start);
            cache.cache_at(
                "example.com",
                host("ns2", "10.0.0.2"),
                10_000 * SECOND,
                start,
            );
            assert_eq!(cache.elements_by_name_at("example.com", start).len(), 2);
            assert!(
                cache
                    .elements_by_name_at("example.com", start + SECOND)
                    .is_empty()
            );
        }

        #[test]
        fn caps_ttl() {
            let start = Instant::now();
            let first = host("ns1", "10.0.0.1");

            let max = cache(0, 100);
            max.cache_at("a.", first.clone(), 1000 * SECOND, start);
            assert_eq!(
                max.elements_by_name_at("a.", start + 99 * SECOND),
                std::slice::from_ref(&first)
            );
            assert!(
                max.elements_by_name_at("a.", start + 100 * SECOND)
                    .is_empty()
            );

            let unlimited = OriginCacheView::new(Duration::ZERO, Duration::MAX).unwrap();
            unlimited.cache_at("a.", first.clone(), Duration::MAX, start);
            assert_eq!(
                unlimited.elements_by_name_at("a.", start + MAX_CACHE_TTL - SECOND),
                [first]
            );
            assert!(
                unlimited
                    .elements_by_name_at("a.", start + MAX_CACHE_TTL)
                    .is_empty()
            );
        }

        #[test]
        fn rejects_invalid_ttls() {
            for (min, max) in [(0, 0), (101, 100)] {
                let error =
                    OriginCacheView::new(Duration::from_secs(min), Duration::from_secs(max))
                        .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{min} {max}");
            }
        }
    }

    mod ordering {
        use super::*;

        #[test]
        fn resolved_replaces_unresolved() {
            let (cache, start) = (cache(0, 100_000), Instant::now());
            let (first, second) = (host("ns1", "10.0.0.1"), host("ns2", "10.0.0.2"));
            cache.cache_at("example.com", unresolved(), 100 * SECOND, start);
            cache.cache_at("example.com", second.clone(), 10_000 * SECOND, start);
            assert_eq!(
                cache.elements_by_name_at("example.com", start),
                [unresolved(), second.clone()]
            );

            cache.cache_at("example.com", first.clone(), 100 * SECOND, start);
            assert_eq!(
                cache.elements_by_name_at("example.com", start),
                [first, second]
            );
        }

        #[test]
        fn unresolved_keeps_resolved() {
            let (cache, start) = (cache(0, 100_000), Instant::now());
            let (first, second) = (host("ns1", "10.0.0.1"), host("ns2", "10.0.0.2"));
            cache.cache_at("example.com", first.clone(), 100 * SECOND, start);
            cache.cache_at("example.com", second.clone(), 10_000 * SECOND, start);
            cache.cache_at("example.com", unresolved(), 100 * SECOND, start);
            cache.cache_at(
                "example.com",
                InetSocketAddress::create_unresolved("NS2", 53),
                100 * SECOND,
                start,
            );
            assert_eq!(
                cache.elements_by_name_at("example.com", start),
                [first, second]
            );
        }

        #[test]
        fn replaces_same_host_ignoring_case() {
            let (cache, start) = (cache(0, 100_000), Instant::now());
            let upper = host("NS1", "10.0.0.3");
            cache.cache_at("example.com", host("ns1", "10.0.0.1"), 100 * SECOND, start);
            cache.cache_at("example.com", upper.clone(), 100 * SECOND, start);
            assert_eq!(cache.elements_by_name_at("example.com", start), [upper]);
        }

        #[test]
        fn skips_origin_without_host() {
            let (cache, start) = (cache(0, 100), Instant::now());
            cache.cache_at(
                "a.",
                InetSocketAddress::create_unresolved("", 53),
                10 * SECOND,
                start,
            );
            assert!(cache.elements_by_name_at("a.", start).is_empty());

            cache.cache_at(
                "a.",
                InetSocketAddress::new(ip("10.0.0.1"), 53),
                10 * SECOND,
                start,
            );
            assert_eq!(cache.elements_by_name_at("a.", start).len(), 1);
        }

        #[test]
        fn preferred_version_first() {
            let start = Instant::now();
            let policy = LookupPolicy::IPV6_PREFERRED;
            let cache = OriginCacheView::new(Duration::ZERO, 100 * SECOND)
                .unwrap()
                .set_comparator(move |a, b| policy.rank_origin(a).cmp(&policy.rank_origin(b)));
            let (v4, v6) = (host("ns1", "10.0.0.1"), host("ns2", "2001:db8::2"));
            for origin in [unresolved_named("ns3"), v4.clone(), v6.clone()] {
                cache.cache_at("example.com", origin, 10 * SECOND, start);
            }
            assert_eq!(
                cache.elements_by_name_at("example.com", start),
                [v6, v4, unresolved_named("ns3")]
            );
        }
    }
}
