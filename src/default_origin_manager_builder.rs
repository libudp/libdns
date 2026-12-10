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
use crate::entities::message::Question;
use crate::hooks::connection_listener::ConnectionListener;
use crate::hooks::default_element_provider::DefaultElementProvider;
use crate::hooks::element_provider::ElementProvider;
use crate::hooks::listener_proxy::ListenerProxy;
use crate::hooks::origin_provider::{DefaultOriginProvider, OriginOrder, OriginProvider};
use crate::origin_manager::OriginManager;
use crate::requests::requester::Requester;
use crate::requests::socket_client::SocketClient;
use crate::utils::buffer::check;
use crate::utils::cache::address_cache_view::AddressCacheView;
use crate::utils::cache::global_cache_view::GlobalCacheView;
use crate::utils::cache::origin_cache_view::OriginCacheView;
use crate::utils::config::client_config::SessionConfig;
use crate::utils::config::client_config::SocketConfig;
use crate::utils::config::client_config::{DEFAULT_FAILURE_EXPIRY, MIN_BUFFER_SIZE};
use crate::utils::config::lookup_config::{LookupConfig, MAX_ATTEMPTS, MAX_NDOTS};
use crate::utils::lookups::lookup_policy::LookupPolicy;
use crate::utils::socket_policy::SocketPolicy;
use libudp::utils::concurrent::ScheduledThreadPoolExecutor;
use log::debug;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const MAX_QUERY_COUNT: usize = 16;
/// The longest time a negative answer is cached, RFC 2308, section 5.
const DEFAULT_ERROR_EXPIRY: Duration = Duration::from_secs(3 * 60 * 60);

struct SessionSettings {
    default_timeout: Option<Duration>,
    lookup_policy: Option<LookupPolicy>,
    search: Option<Vec<String>>,
    ndots: Option<u32>,
    early_enabled: bool,
    deep_lookup_enabled: bool,
    max_query_count: usize,
    merge_limit: usize,
    attempts: Option<u32>,
    failure_expiry: Duration,
}

impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            default_timeout: None,
            lookup_policy: None,
            search: None,
            ndots: None,
            early_enabled: false,
            deep_lookup_enabled: true,
            max_query_count: MAX_QUERY_COUNT,
            merge_limit: 0,
            attempts: None,
            failure_expiry: DEFAULT_FAILURE_EXPIRY,
        }
    }
}

#[derive(Default)]
struct CacheSettings {
    address: Option<Arc<AddressCacheView>>,
    cname: Option<Arc<GlobalCacheView>>,
    origin: Option<Arc<OriginCacheView>>,
    required_range: Option<(Duration, Duration)>,
    error_expiry: Option<Duration>,
}

#[derive(Default)]
struct HookSettings {
    element_provider: Option<Arc<dyn ElementProvider>>,
    origin_provider: Option<Arc<dyn OriginProvider>>,
    origin_order: Option<OriginOrder>,
    connection_listeners: Vec<Arc<dyn ConnectionListener>>,
    proxy: Option<Vec<SocketAddr>>,
}

/// Used to create new [`OriginManager`] instances.
pub struct DefaultOriginManagerBuilder {
    lookup_config: Option<LookupConfig>,
    local_address: Option<SocketAddr>,
    tcp_enabled: bool,
    event_pool: Option<ScheduledThreadPoolExecutor>,
    socket: SocketConfig,
    session: SessionSettings,
    caches: CacheSettings,
    hooks: HookSettings,
}

impl Default for DefaultOriginManagerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultOriginManagerBuilder {
    /// Creates a [`DefaultOriginManagerBuilder`] with recommended default settings.
    ///
    /// Note that these defaults can potentially change in the future.
    pub fn new() -> Self {
        Self {
            lookup_config: None,
            local_address: None,
            tcp_enabled: true,
            event_pool: None,
            socket: SocketConfig::default(),
            session: SessionSettings::default(),
            caches: CacheSettings::default(),
            hooks: HookSettings::default(),
        }
    }

    /// Sets the [`LookupConfig`] that should be used for the origins, the search domains and the timeout.
    ///
    /// Default: [`LookupConfig::system`]
    pub fn set_lookup_config(mut self, config: LookupConfig) -> Self {
        self.lookup_config = Some(config);
        self
    }

    /// Sets the local address the sockets are bound to.
    ///
    /// Default: `[::]:0`, or `0.0.0.0:0` if IPv6 is not available
    pub fn set_local_address(mut self, address: SocketAddr) -> Self {
        self.local_address = Some(address);
        self
    }

    /// Whether truncated responses are asked again over TCP. On by default.
    pub fn set_tcp_enabled(mut self, enable: bool) -> Self {
        self.tcp_enabled = enable;
        self
    }

    /// Whether a query should be retried over TCP when it times out.
    pub fn set_request_timeout_retry(mut self, enable: bool) -> Self {
        self.socket.retry_on_timeout = enable;
        self
    }

    /// Sets the [`AddressCacheView`] that should be used to cache the addresses.
    ///
    /// The times of [`set_required_range`](Self::set_required_range) and
    /// [`set_error_cache_expiry`](Self::set_error_cache_expiry) are ignored for this cache.
    pub fn set_address_cache(mut self, cache: Arc<AddressCacheView>) -> Self {
        self.caches.address = Some(cache);
        self
    }

    /// Sets the [`GlobalCacheView`] for the aliases, see [`set_address_cache`](Self::set_address_cache).
    pub fn set_cname_cache(mut self, cache: Arc<GlobalCacheView>) -> Self {
        self.caches.cname = Some(cache);
        self
    }

    /// Same as above, for the origins.
    pub fn set_origin_cache(mut self, cache: Arc<OriginCacheView>) -> Self {
        self.caches.origin = Some(cache);
        self
    }

    /// Configure the minimal and maximal time for which a response is kept in the caches.
    ///
    /// Default: [`Duration::ZERO`] and [`Duration::MAX`]
    pub fn set_required_range(mut self, min: Duration, max: Duration) -> Self {
        self.caches.required_range = Some((min, max));
        self
    }

    /// Sets the longest time for which a negative answer is kept in the cache. The answer itself sets the time, RFC
    /// 2308, section 5. With [`Duration::ZERO`] negative answers are not cached.
    ///
    /// Default: 3 hours
    pub fn set_error_cache_expiry(mut self, expiry: Duration) -> Self {
        self.caches.error_expiry = Some(expiry);
        self
    }

    /// Sets the time for which a failed lookup without a negative answer is kept in the cache, for example when the
    /// servers did not respond or failed, RFC 9520. With [`Duration::ZERO`] these failures are not cached.
    ///
    /// Default: 5 seconds
    pub fn set_failure_cache_expiry(mut self, expiry: Duration) -> Self {
        self.session.failure_expiry = expiry;
        self
    }

    /// Sets the number of times the name servers are asked before a query fails. The number has to be between 1 and
    /// 5, otherwise [`build`](Self::build) fails.
    ///
    /// Default: the `attempts` of the [`LookupConfig`]
    pub fn set_attempts(mut self, attempts: u32) -> Self {
        self.session.attempts = Some(attempts);
        self
    }

    /// Default timeout to apply to every query.
    ///
    /// If the query doesn't get a response within the specified timeout it will fail. This will use no timeout if
    /// set to [`Duration::ZERO`].
    ///
    /// Default: the timeout of the [`LookupConfig`]
    pub fn set_default_timeout(mut self, timeout: Duration) -> Self {
        self.session.default_timeout = Some(timeout);
        self
    }

    /// Configure the lookup policy.
    ///
    /// This will decide which IP versions are resolved and which one is preferred.
    ///
    /// Default: [`LookupPolicy::detect`]
    pub fn set_lookup_policy(mut self, policy: LookupPolicy) -> Self {
        self.session.lookup_policy = Some(policy);
        self
    }

    /// Sets whether or not a lookup should complete as soon as the addresses of the preferred IP version are found,
    /// without waiting for the other one.
    ///
    /// Default: `false`
    pub fn set_early_enabled(mut self, enable: bool) -> Self {
        self.session.early_enabled = enable;
        self
    }

    /// Sets the RD bit of the queries. Default: `true`
    pub fn set_deep_lookup_enabled(mut self, enable: bool) -> Self {
        self.session.deep_lookup_enabled = enable;
        self
    }

    /// Sets the maximum amount of queries that a single lookup may send (16 by default).
    pub fn set_max_query_count(mut self, query_count: usize) -> Self {
        self.session.max_query_count = query_count;
        self
    }

    /// The maximum size, in bytes, of the buffer used for reading responses.
    ///
    /// This is also the size of the responses that the origins are asked to send over UDP. The size has to be at least
    /// `512`, otherwise [`build`](Self::build) fails.
    ///
    /// Default: `1232`, which avoids the fragmentation of the responses on most paths
    pub fn set_max_buffer_size(mut self, max_buffer_size: u16) -> Self {
        self.socket.max_buffer_size = max_buffer_size;
        self
    }

    /// Sets whether or not the OPT record should be added to the queries.
    ///
    /// An origin that fails a query with the OPT record is asked again without it, and from then on never with it.
    ///
    /// Default: `true`
    pub fn set_extension_enabled(mut self, enable: bool) -> Self {
        self.socket.extension_enabled = enable;
        self
    }

    /// Sets whether or not the case of the name of a query is randomized and checked in the response.
    ///
    /// Some origins do not keep the case of the name in their responses. Queries to these will time out if this is
    /// enabled.
    ///
    /// Default: `false`
    pub fn set_casing_checks_enabled(mut self, enable: bool) -> Self {
        self.socket.casing_checks_enabled = enable;
        self
    }

    /// Configure the socket policy.
    ///
    /// This will decide whether the lookups share one socket or each lookup uses a socket of its own.
    ///
    /// Default: [`SocketPolicy::All`]
    pub fn set_socket_policy(mut self, policy: SocketPolicy) -> Self {
        self.socket.socket_policy = policy;
        self
    }

    /// Sets the number of sockets the lookups share with [`SocketPolicy::All`]. Every socket has its own random
    /// port and every query picks one of them, which makes spoofed responses harder to place. The number has to be
    /// at least `1`, otherwise [`build`](Self::build) fails.
    ///
    /// Default: `4`
    pub fn set_socket_count(mut self, count: usize) -> Self {
        self.socket.socket_count = count;
        self
    }

    /// Sets the time an unused TCP connection to an origin is kept open to be used again. With [`Duration::ZERO`]
    /// every connection is closed once its query is done.
    ///
    /// Default: 10 seconds
    pub fn set_tcp_idle_timeout(mut self, timeout: Duration) -> Self {
        self.socket.tcp_idle_timeout = timeout;
        self
    }

    /// Sets the [`ScheduledThreadPoolExecutor`] that should be used for the sockets and the callbacks.
    ///
    /// The pool will not be shutdown automatically when the [`OriginManager`] is shutdown.
    ///
    /// Default: [`ScheduledThreadPoolExecutor`] with one shard, which is shutdown with the [`OriginManager`]
    pub fn set_event_pool(mut self, pool: ScheduledThreadPoolExecutor) -> Self {
        self.event_pool = Some(pool);
        self
    }

    /// Sets the [`ElementProvider`] that should be used to resolve a host before any query is sent.
    ///
    /// Default: [`DefaultElementProvider::system`]
    pub fn set_element_provider(mut self, provider: Arc<dyn ElementProvider>) -> Self {
        self.hooks.element_provider = Some(provider);
        self
    }

    /// Sets the [`OriginProvider`] that should be used to decide which origins are asked.
    ///
    /// Default: [`DefaultOriginProvider`] with the origins of the [`LookupConfig`]
    pub fn set_origin_provider(mut self, provider: Arc<dyn OriginProvider>) -> Self {
        self.hooks.origin_provider = Some(provider);
        self
    }

    /// Adds the provided listener to the list of listeners that will be used for every query.
    pub fn add_connection_listener(mut self, listener: Arc<dyn ConnectionListener>) -> Self {
        self.hooks.connection_listeners.push(listener);
        self
    }

    /// Sets the addresses that [`OriginManager::request_default`] sends its queries to.
    ///
    /// This does not change the origins that are asked by the lookups, use
    /// [`set_origin_provider`](Self::set_origin_provider) for those.
    ///
    /// Default: the origins of the [`OriginProvider`]
    pub fn set_proxy(mut self, addresses: Vec<SocketAddr>) -> Self {
        self.hooks.proxy = Some(addresses);
        self
    }

    /// Configure the order in which the origins are asked.
    ///
    /// Default: [`OriginOrder::Rotational`] if the [`LookupConfig`] has the `rotate` option, otherwise
    /// [`OriginOrder::Sequential`]
    pub fn set_origin_order(mut self, order: OriginOrder) -> Self {
        self.hooks.origin_order = Some(order);
        self
    }

    /// Sets the search domains. Duplicates are dropped.
    pub fn set_search(mut self, search: Vec<String>) -> Self {
        self.session.search = Some(search);
        self
    }

    /// Sets the number of dots which must appear in a name before an initial absolute query will be made.
    ///
    /// A name with less dots is first tried with the search domains, any other name is first tried as it is and
    /// then with the search domains. Values above 15 are treated as 15, like `ndots` in resolv.conf(5).
    ///
    /// Default: the `ndots` of the [`LookupConfig`]
    pub fn set_ndots(mut self, ndots: u32) -> Self {
        self.session.ndots = Some(ndots);
        self
    }

    /// Sets the maximum amount of pending queries that are kept to merge queries with the same question.
    ///
    /// A query whose question is already pending is not sent, it waits for the response of the pending one. Queries
    /// with additional records are never merged.
    ///
    /// Default: `0`, queries are not merged
    pub fn set_merge_limit(mut self, limit: usize) -> Self {
        self.session.merge_limit = limit;
        self
    }

    /// Builds a new [`OriginManager`] instance.
    ///
    /// # Errors
    ///
    /// Returns an error if a setting is not valid or the sockets could not be bound.
    pub fn build(mut self) -> io::Result<OriginManager> {
        if self.socket.max_buffer_size < MIN_BUFFER_SIZE {
            return Err(check("Max buffer size may not be less than 512"));
        }
        if self.socket.socket_count == 0 {
            return Err(check("Socket count may not be negative or zero"));
        }
        if self
            .session
            .attempts
            .is_some_and(|attempts| !(1..=MAX_ATTEMPTS).contains(&attempts))
        {
            return Err(check("Attempts must be between 1 and 5"));
        }
        let lookup = self
            .lookup_config
            .take()
            .unwrap_or_else(LookupConfig::system);
        let policy = self
            .session
            .lookup_policy
            .unwrap_or_else(LookupPolicy::detect);
        let (address_cache, cname_cache, origin_cache) = self.create_caches(policy)?;
        let element_provider = self
            .hooks
            .element_provider
            .take()
            .unwrap_or_else(|| Arc::new(DefaultElementProvider::system()));
        let origin_provider = self.create_origin_provider(&lookup);
        let session_config = self.create_session_config(lookup, policy);

        let client = SocketClient::new(
            session_config,
            self.socket.clone(),
            self.local_address,
            self.tcp_enabled,
            self.event_pool.take(),
        )?;
        let requester = Requester::new(
            client.clone(),
            element_provider,
            address_cache,
            origin_provider,
            origin_cache,
            cname_cache,
            create_listener_proxy(std::mem::take(&mut self.hooks.connection_listeners)),
        );
        let proxy = self
            .hooks
            .proxy
            .take()
            .map(|proxy| proxy.into_iter().map(InetSocketAddress::from).collect());
        Ok(OriginManager::new(client, requester, proxy))
    }

    fn create_caches(
        &mut self,
        policy: LookupPolicy,
    ) -> io::Result<(
        Arc<AddressCacheView>,
        Arc<GlobalCacheView>,
        Arc<OriginCacheView>,
    )> {
        let (min, max) = self
            .caches
            .required_range
            .unwrap_or((Duration::ZERO, Duration::MAX));
        let failure = self.caches.error_expiry.unwrap_or(DEFAULT_ERROR_EXPIRY);
        let has_ttl = self.caches.required_range.is_some() || self.caches.error_expiry.is_some();
        let note = |set: bool, name: &str| {
            if set && has_ttl {
                debug!("{name} and TTLs are mutually exclusive. TTLs are ignored.");
            }
        };
        note(self.caches.address.is_some(), "address_cache");
        note(self.caches.cname.is_some(), "cname_cache");
        note(self.caches.origin.is_some(), "origin_cache");
        let address_cache = match self.caches.address.take() {
            Some(cache) => cache,
            None => Arc::new(AddressCacheView::new(min, max, failure)?),
        };
        let cname_cache = match self.caches.cname.take() {
            Some(cache) => cache,
            None => Arc::new(GlobalCacheView::new(min, max)?),
        };
        let origin_cache = match self.caches.origin.take() {
            Some(cache) => cache,
            None => Arc::new(
                OriginCacheView::new(min, max)?
                    // Comparator that ensures we will try first to use the nameservers that use our preferred address type.
                    .set_comparator(move |a, b| policy.rank_origin(a).cmp(&policy.rank_origin(b))),
            ),
        };
        Ok((address_cache, cname_cache, origin_cache))
    }

    fn create_origin_provider(&mut self, lookup: &LookupConfig) -> Arc<dyn OriginProvider> {
        self.hooks.origin_provider.take().unwrap_or_else(|| {
            let provider = DefaultOriginProvider::new(lookup);
            Arc::new(match self.hooks.origin_order {
                Some(order) => provider.set_order(order),
                None => provider,
            })
        })
    }

    fn create_session_config(
        &mut self,
        lookup: LookupConfig,
        policy: LookupPolicy,
    ) -> SessionConfig {
        SessionConfig {
            default_timeout: Some(self.session.default_timeout.unwrap_or(lookup.timeout)),
            deep_lookup_enabled: self.session.deep_lookup_enabled,
            lookup_policy: policy,
            search: search_domains(self.session.search.take().unwrap_or(lookup.search)),
            ndots: self.session.ndots.unwrap_or(lookup.ndots).min(MAX_NDOTS),
            merge_limit: self.session.merge_limit,
            max_query_count: Some(self.session.max_query_count),
            early_enabled: self.session.early_enabled,
            attempts: self.session.attempts.unwrap_or(lookup.attempts),
            failure_expiry: self.session.failure_expiry,
        }
    }
}

/// Drops the root domain and duplicates, and a leading dot of a domain, so every candidate is a valid name.
fn search_domains(search: Vec<String>) -> Vec<String> {
    let mut unique: Vec<String> = Vec::with_capacity(search.len());
    for domain in search {
        let domain = domain.strip_prefix('.').unwrap_or(&domain);
        if !domain.is_empty() && !unique.iter().any(|known| known == domain) {
            unique.push(domain.to_owned());
        }
    }
    unique
}

fn create_listener_proxy(listeners: Vec<Arc<dyn ConnectionListener>>) -> Arc<dyn ListenerProxy> {
    if listeners.is_empty() {
        Arc::new(())
    } else {
        Arc::new(move |_: &Question| listeners.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_search_domain() {
        let search = [".", "lan.example", ".lan.example", "corp.example", ""]
            .map(str::to_owned)
            .to_vec();

        assert_eq!(search_domains(search), ["lan.example", "corp.example"]);
    }
}
