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

use crate::utils::cache::read_write_lock_cache::{MAX_CACHE_TTL, ReadWriteLockCache, clamp};
use crate::utils::name;
use std::time::{Duration, Instant};
use std::{fmt, io};

/// View on the cache of the aliases, the CNAME record of a name.
pub struct GlobalCacheView {
    cache: ReadWriteLockCache<String>,
    min_ttl: Duration,
    max_ttl: Duration,
}

impl GlobalCacheView {
    /// Creates a [`GlobalCacheView`] with the minimal and maximal time an alias is cached.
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
                cache: ReadWriteLockCache::new(
                    |_| true,
                    |target, other| target.eq_ignore_ascii_case(other),
                ),
                min_ttl: min_ttl.min(MAX_CACHE_TTL),
                max_ttl: max_ttl.min(MAX_CACHE_TTL),
            })
        }
    }

    pub(crate) fn element_by_name_at(&self, name: &str, now: Instant) -> Option<String> {
        self.cache
            .get(&name::normalize(name), now)
            .into_iter()
            .next()
    }

    pub(crate) fn cache_at(
        &self,
        name: &str,
        target: &str,
        authoritative: bool,
        ttl: Duration,
        now: Instant,
    ) {
        let ttl = clamp(ttl, self.min_ttl, self.max_ttl);
        self.cache.put(
            &name::normalize(name),
            target.to_owned(),
            authoritative,
            ttl,
            now,
        );
    }
}

impl GlobalCacheView {
    /// The target of the alias matching the given name, or `None` if it is not cached.
    pub fn element_by_name(&self, name: &str) -> Option<String> {
        self.element_by_name_at(name, Instant::now())
    }

    /// Caches the target of an alias for the given name and time.
    ///
    /// A target of an authoritative response is not replaced by one of a response that is not authoritative.
    pub fn cache(&self, name: &str, target: &str, authoritative: bool, ttl: Duration) {
        self.cache_at(name, target, authoritative, ttl, Instant::now());
    }

    /// Removes the alias matching the given name. Returns whether it was cached.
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

impl fmt::Debug for GlobalCacheView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlobalCacheView")
            .field("min_ttl", &self.min_ttl)
            .field("max_ttl", &self.max_ttl)
            .field("len", &self.cache.len(Instant::now()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn cache(min: u64, max: u64) -> GlobalCacheView {
        GlobalCacheView::new(Duration::from_secs(min), Duration::from_secs(max)).unwrap()
    }

    #[test]
    fn finds_target() {
        let (cache, start) = (cache(0, 100), Instant::now());
        assert_eq!(cache.element_by_name_at("www.example.com.", start), None);
        cache.cache_at(
            "www.example.com.",
            "example.com.",
            false,
            10 * SECOND,
            start,
        );
        assert_eq!(
            cache
                .element_by_name_at("WWW.example.com", start)
                .as_deref(),
            Some("example.com.")
        );
    }

    #[test]
    fn authoritative_wins() {
        let (cache, start) = (cache(0, 100), Instant::now());
        cache.cache_at("a.", "b.", true, 10 * SECOND, start);
        cache.cache_at("a.", "c.", false, 10 * SECOND, start);
        assert_eq!(cache.element_by_name_at("a.", start).as_deref(), Some("b."));

        cache.cache_at("a.", "d.", true, 10 * SECOND, start);
        assert_eq!(cache.element_by_name_at("a.", start).as_deref(), Some("d."));
    }

    #[test]
    fn clamps_ttl() {
        let start = Instant::now();
        let cache = cache(10, 100);
        cache.cache_at("short.", "x.", false, 3 * SECOND, start);
        cache.cache_at("long.", "x.", false, 1000 * SECOND, start);
        assert!(
            cache
                .element_by_name_at("short.", start + 9 * SECOND)
                .is_some()
        );
        assert!(
            cache
                .element_by_name_at("short.", start + 10 * SECOND)
                .is_none()
        );
        assert!(
            cache
                .element_by_name_at("long.", start + 99 * SECOND)
                .is_some()
        );
        assert!(
            cache
                .element_by_name_at("long.", start + 100 * SECOND)
                .is_none()
        );
    }

    #[test]
    fn cleans_up_and_clears() {
        let cache = cache(0, 100);
        cache.cache("a.", "x.", false, 10 * SECOND);
        cache.cache("b.", "y.", false, 10 * SECOND);
        assert!(cache.remove("a."));
        assert!(!cache.remove("a."));
        assert_eq!(cache.element_by_name("b.").as_deref(), Some("y."));
        cache.clear();
        assert_eq!(cache.element_by_name("b."), None);
    }
}
