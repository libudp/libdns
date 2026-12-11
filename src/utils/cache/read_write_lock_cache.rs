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

use rustc_hash::FxHashMap;
use std::cmp::Ordering;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

pub(crate) const MAX_CACHE_TTL: Duration = Duration::from_secs(63_072_000);

pub(crate) fn clamp(ttl: Duration, min: Duration, max: Duration) -> Duration {
    ttl.min(max).max(min)
}

pub(crate) struct ReadWriteLockCache<E> {
    state: RwLock<State<E>>,
    is_replace: fn(&E) -> bool,
    equals: fn(&E, &E) -> bool,
    comparator: Box<Comparator<E>>,
}

pub(crate) type Comparator<E> = dyn Fn(&E, &E) -> Ordering + Send + Sync;

struct State<E> {
    names: FxHashMap<String, Entries<E>>,
    next_expiry: Option<Instant>,
}

struct Entries<E> {
    list: Vec<E>,
    authoritative: bool,
    expires: Instant,
}

impl<E: Clone> ReadWriteLockCache<E> {
    pub(crate) fn new(is_replace: fn(&E) -> bool, equals: fn(&E, &E) -> bool) -> Self {
        let state = RwLock::new(State {
            names: FxHashMap::default(),
            next_expiry: None,
        });
        Self {
            state,
            is_replace,
            equals,
            // Without a comparator the elements keep the order they were added in, the sort is stable.
            comparator: Box::new(|_, _| Ordering::Equal),
        }
    }

    pub(crate) fn set_comparator(
        mut self,
        comparator: impl Fn(&E, &E) -> Ordering + Send + Sync + 'static,
    ) -> Self {
        self.comparator = Box::new(comparator);
        self
    }

    pub(crate) fn get(&self, name: &str, now: Instant) -> Vec<E> {
        self.read(name, now, <[E]>::to_vec)
    }

    /// Reads the entries of the given name under the lock, without copying them.
    pub(crate) fn read<R>(&self, name: &str, now: Instant, read: impl FnOnce(&[E]) -> R) -> R {
        let state = self.read_lock();
        match state.names.get(name) {
            Some(entries) if entries.expires > now => read(&entries.list),
            _ => read(&[]),
        }
    }

    pub(crate) fn remove(&self, name: &str, now: Instant) -> Vec<E> {
        let mut state = self.write_lock();
        state.purge(now);
        match state.names.remove(name) {
            Some(entries) => entries.list,
            None => Vec::new(),
        }
    }

    pub(crate) fn put(
        &self,
        name: &str,
        value: E,
        authoritative: bool,
        ttl: Duration,
        now: Instant,
    ) {
        self.merge(name, value, authoritative, ttl, now, |_| false);
    }

    pub(crate) fn merge(
        &self,
        name: &str,
        value: E,
        authoritative: bool,
        ttl: Duration,
        now: Instant,
        skip: impl FnOnce(&[E]) -> bool,
    ) {
        let mut state = self.write_lock();
        state.purge(now);
        let entries = state.names.get(name);
        if let Some(entries) = entries {
            if skip(&entries.list) {
                return;
            }
        }

        let comparator = &*self.comparator;
        let expires = match state.names.get_mut(name) {
            Some(entries) => {
                entries.add(
                    value,
                    authoritative,
                    now + ttl,
                    self.is_replace,
                    self.equals,
                    comparator,
                );
                entries.expires
            }
            None => {
                let expires = now + ttl;
                state.names.insert(
                    name.to_owned(),
                    Entries {
                        list: vec![value],
                        authoritative,
                        expires,
                    },
                );
                expires
            }
        };
        state.next_expiry = Some(state.next_expiry.map_or(expires, |next| next.min(expires)));
    }

    pub(crate) fn clear(&self) {
        let mut state = self.write_lock();
        state.names.clear();
        state.next_expiry = None;
    }

    pub(crate) fn for_each(&self, now: Instant, mut action: impl FnMut(&E)) {
        let state = self.read_lock();
        for entries in state.names.values().filter(|entries| entries.expires > now) {
            entries.list.iter().for_each(&mut action);
        }
    }

    pub(crate) fn to_vec(&self, now: Instant) -> Vec<E> {
        let mut elements = Vec::new();
        self.for_each(now, |element| elements.push(element.clone()));
        elements
    }

    pub(crate) fn len(&self, now: Instant) -> usize {
        let mut count = 0;
        self.for_each(now, |_| count += 1);
        count
    }

    pub(crate) fn is_empty(&self, now: Instant) -> bool {
        self.read_lock()
            .names
            .values()
            .all(|entries| entries.expires <= now)
    }

    fn read_lock(&self) -> RwLockReadGuard<'_, State<E>> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_lock(&self) -> RwLockWriteGuard<'_, State<E>> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<E> State<E> {
    fn purge(&mut self, now: Instant) {
        let mut due = false;
        if let Some(next) = self.next_expiry {
            due = next <= now;
        }
        if due {
            self.names.retain(|_, entries| entries.expires > now);
            self.next_expiry = self.names.values().map(|entries| entries.expires).min();
        }
    }
}

impl<E: Clone> Entries<E> {
    fn add(
        &mut self,
        element: E,
        authoritative: bool,
        expires: Instant,
        is_replace: fn(&E) -> bool,
        equals: fn(&E, &E) -> bool,
        comparator: &Comparator<E>,
    ) {
        if self.authoritative && !authoritative {
            return;
        }

        let mut first_replaces = false;
        if let Some(first) = self.list.first() {
            first_replaces = is_replace(first);
        }
        let replace = self.authoritative != authoritative || is_replace(&element) || first_replaces;
        let mut list = if replace {
            Vec::new()
        } else {
            std::mem::take(&mut self.list)
        };
        self.authoritative = authoritative;

        if list.iter().any(|entry| equals(&element, entry)) {
            for entry in list.iter_mut().filter(|entry| equals(&element, entry)) {
                *entry = element.clone();
            }
        } else {
            list.push(element);
        }
        list.sort_by(comparator);
        self.list = list;
        self.expires = self.expires.min(expires);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn cache() -> ReadWriteLockCache<u32> {
        ReadWriteLockCache::new(|value| *value == 0, |a, b| a == b)
    }

    mod expiry {
        use super::*;

        #[test]
        fn expires_by_name() {
            let (cache, start) = (cache(), Instant::now());
            cache.put("a.", 1, false, 10 * SECOND, start);
            cache.put("a.", 2, false, 5 * SECOND, start);
            assert_eq!(cache.get("a.", start + 4 * SECOND), [1, 2]);
            assert_eq!(cache.get("a.", start + 5 * SECOND), Vec::<u32>::new());
        }

        #[test]
        fn longer_ttl_keeps_expiry() {
            let (cache, start) = (cache(), Instant::now());
            cache.put("a.", 1, false, 5 * SECOND, start);
            cache.put("a.", 2, false, 50 * SECOND, start);
            assert!(cache.get("a.", start + 5 * SECOND).is_empty());
        }

        #[test]
        fn purges_on_write() {
            let (cache, start) = (cache(), Instant::now());
            cache.put("a.", 1, false, 5 * SECOND, start);
            cache.put("b.", 2, false, 20 * SECOND, start);
            assert_eq!(cache.len(start + 10 * SECOND), 1);

            cache.put("c.", 3, false, 20 * SECOND, start + 10 * SECOND);
            assert_eq!(cache.state.read().unwrap().names.len(), 2);
            assert!(cache.is_empty(start + 30 * SECOND));
            assert_eq!(cache.to_vec(start + 30 * SECOND), Vec::<u32>::new());
        }
    }

    mod contents {
        use super::*;

        #[test]
        fn replaces_and_deduplicates() {
            let (cache, start) = (cache(), Instant::now());
            for value in [1, 2, 2, 3] {
                cache.put("a.", value, false, 10 * SECOND, start);
            }
            assert_eq!(cache.get("a.", start), [1, 2, 3]);

            cache.put("a.", 0, false, 10 * SECOND, start);
            assert_eq!(cache.get("a.", start), [0]);
            cache.put("a.", 4, false, 10 * SECOND, start);
            assert_eq!(cache.get("a.", start), [4]);
        }

        #[test]
        fn keeps_authoritative_elements() {
            let (cache, start) = (cache(), Instant::now());
            cache.put("a.", 1, true, 10 * SECOND, start);
            cache.put("a.", 2, false, 10 * SECOND, start);
            cache.put("a.", 3, true, 10 * SECOND, start);
            assert_eq!(cache.get("a.", start), [1, 3]);

            cache.put("b.", 1, false, 10 * SECOND, start);
            cache.put("b.", 2, true, 10 * SECOND, start);
            assert_eq!(cache.get("b.", start), [2]);
        }

        #[test]
        fn removes_and_clears() {
            let (cache, start) = (cache(), Instant::now());
            cache.put("a.", 1, false, 10 * SECOND, start);
            cache.put("b.", 2, false, 10 * SECOND, start);
            assert_eq!(cache.remove("a.", start), [1]);
            assert!(cache.remove("a.", start).is_empty());
            assert!(cache.remove("b.", start + 10 * SECOND).is_empty());
            cache.put("c.", 3, false, 10 * SECOND, start);
            cache.clear();
            assert!(cache.is_empty(start));
        }
    }
}
