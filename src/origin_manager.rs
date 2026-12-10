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
use crate::entities::record::Record;
use crate::hooks::element_provider::ElementProvider;
use crate::hooks::listener_proxy::ListenerProxy;
use crate::hooks::origin_provider::OriginProvider;
use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
use crate::interactions::request::Client;
use crate::requests::lookup_action::LookupAction;
use crate::requests::requester::Requester;
use crate::requests::socket_client::SocketClient;
use crate::utils::address::is_unsafe;
use crate::utils::cache::address_cache_view::AddressCacheView;
use crate::utils::cache::global_cache_view::GlobalCacheView;
use crate::utils::cache::origin_cache_view::OriginCacheView;
use crate::utils::lookups::lookup_policy::LookupPolicy;
use crate::utils::socket_policy::SocketPolicy;
use libudp::utils::concurrent::CompletableFuture;
use libudp::utils::concurrent::ScheduledThreadPoolExecutor;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// The core of libdns. All parts of the API can be accessed starting from this struct.
///
/// Use [`DefaultOriginManagerBuilder`] to create an instance.
///
/// [`DefaultOriginManagerBuilder`]: crate::DefaultOriginManagerBuilder
pub struct OriginManager {
    client: Arc<SocketClient>,
    requester: Arc<Requester>,
    proxy: Option<Vec<InetSocketAddress>>,
}

impl OriginManager {
    pub(crate) fn new(
        client: Arc<SocketClient>,
        requester: Arc<Requester>,
        proxy: Option<Vec<InetSocketAddress>>,
    ) -> Self {
        Self {
            client,
            requester,
            proxy,
        }
    }

    /// [`AddressCacheView`] of all cached addresses.
    pub fn address_cache(&self) -> &AddressCacheView {
        self.requester.address_cache()
    }

    /// [`GlobalCacheView`] of all cached aliases.
    pub fn cname_cache(&self) -> &GlobalCacheView {
        self.requester.cname_cache()
    }

    /// [`OriginCacheView`] of all cached origins.
    pub fn origin_cache(&self) -> &OriginCacheView {
        self.requester.origin_cache()
    }

    /// The default timeout to apply to every query.
    ///
    /// If the timeout has been disabled, this will return `None`.
    pub fn default_timeout(&self) -> Option<Duration> {
        self.client.session_config().timeout()
    }

    /// The [`LookupPolicy`] used by this [`OriginManager`] instance.
    pub fn lookup_policy(&self) -> LookupPolicy {
        self.client.session_config().lookup_policy
    }

    /// The search domains used by this [`OriginManager`] instance.
    pub fn search(&self) -> &[String] {
        &self.client.session_config().search
    }

    /// The number of dots which must appear in a name before an initial absolute query will be made.
    pub fn ndots(&self) -> u32 {
        self.client.session_config().ndots
    }

    /// Used to determine whether or not recursion is desired for the queries (RD).
    pub fn is_deep_lookup_enabled(&self) -> bool {
        self.client.session_config().deep_lookup_enabled
    }

    /// See [`DefaultOriginManagerBuilder::set_early_enabled`](crate::DefaultOriginManagerBuilder::set_early_enabled).
    pub fn is_early_enabled(&self) -> bool {
        self.client.session_config().early_enabled
    }

    /// This value is the maximum amount of queries that a single lookup may send.
    ///
    /// Can be set using [`DefaultOriginManagerBuilder::set_max_query_count`].
    ///
    /// [`DefaultOriginManagerBuilder::set_max_query_count`]: crate::DefaultOriginManagerBuilder::set_max_query_count
    pub fn max_query_count(&self) -> Option<usize> {
        self.client.session_config().max_query_count
    }

    /// This value is the maximum amount of pending queries that are kept to merge queries with the same question.
    ///
    /// Can be set using [`DefaultOriginManagerBuilder::set_merge_limit`].
    ///
    /// [`DefaultOriginManagerBuilder::set_merge_limit`]: crate::DefaultOriginManagerBuilder::set_merge_limit
    pub fn merge_limit(&self) -> usize {
        self.client.session_config().merge_limit
    }

    /// Used to determine whether or not a query is retried over TCP when it times out.
    pub fn is_retry_on_timeout(&self) -> bool {
        self.client.socket_config().retry_on_timeout
    }

    /// Size of the read buffer in bytes.
    pub fn max_buffer_size(&self) -> u16 {
        self.client.socket_config().max_buffer_size
    }

    /// Used to determine whether or not the OPT record is added to the queries.
    pub fn is_extension_enabled(&self) -> bool {
        self.client.socket_config().extension_enabled
    }

    /// Used to determine whether or not the case of the name of a query is randomized and checked in the response.
    pub fn is_casing_checks_enabled(&self) -> bool {
        self.client.socket_config().casing_checks_enabled
    }

    /// The [`SocketPolicy`] used by this [`OriginManager`] instance.
    pub fn socket_policy(&self) -> SocketPolicy {
        self.client.socket_config().socket_policy
    }

    /// The addresses that [`request_default`](Self::request_default) sends its queries to.
    ///
    /// These are the origins of the [`OriginProvider`], unless other addresses were set using
    /// [`DefaultOriginManagerBuilder::set_proxy`].
    ///
    /// [`DefaultOriginManagerBuilder::set_proxy`]: crate::DefaultOriginManagerBuilder::set_proxy
    pub fn origins(&self) -> Vec<InetSocketAddress> {
        match &self.proxy {
            Some(proxy) => proxy.clone(),
            None => self.requester.origin_provider().elements(),
        }
    }

    /// [`ScheduledThreadPoolExecutor`] used to handle the sockets and the [`LookupAction`] callbacks.
    pub fn event_pool(&self) -> &ScheduledThreadPoolExecutor {
        self.client.events()
    }

    /// The [`ElementProvider`] used by this [`OriginManager`] instance.
    pub fn element_provider(&self) -> &Arc<dyn ElementProvider> {
        self.requester.element_provider()
    }

    /// The [`OriginProvider`] used by this [`OriginManager`] instance.
    pub fn origin_provider(&self) -> &Arc<dyn OriginProvider> {
        self.requester.origin_provider()
    }

    /// The [`ListenerProxy`] used by this [`OriginManager`] instance.
    pub fn listener_proxy(&self) -> &Arc<dyn ListenerProxy> {
        self.requester.listener_proxy()
    }

    /// Attempts to retrieve an address based on the provided host name.
    ///
    /// If the address is cached, this will directly return it in a completed [`LookupAction`] without making a
    /// request.
    pub fn retrieve_by_name(&self, inet_host: &str) -> LookupAction<IpAddr> {
        self.retrieve_by_name_with(inet_host, &[])
    }

    /// Attempts to retrieve an address based on the provided host name, with the additional records added to every
    /// query.
    ///
    /// This will always make a request, the cache is not used.
    pub fn retrieve_by_name_with(
        &self,
        inet_host: &str,
        additional_records: &[Record],
    ) -> LookupAction<IpAddr> {
        self.requester
            .retrieve_by_name(Some(inet_host), additional_records)
    }

    /// Attempts to retrieve an address based on the provided host name, `None` if the lookup failed or the address
    /// is [unsafe].
    ///
    /// [unsafe]: crate::dns::is_unsafe
    pub fn retrieve_safe_by_name(&self, inet_host: &str) -> LookupAction<Option<IpAddr>> {
        let address = self.retrieve_by_name(inet_host).into_future();
        let safe = CompletableFuture::new();
        let (result, source) = (safe.clone(), address.clone());
        address.when_complete(move |_| {
            result.complete(source.get().ok().filter(|&address| !is_unsafe(address)));
        });
        LookupAction::new(safe)
    }

    /// Attempts to retrieve all addresses based on the provided host name.
    ///
    /// If the addresses are cached, this will directly return them in a completed [`LookupAction`] without making a
    /// request.
    pub fn retrieve_all_by_name(&self, inet_host: &str) -> LookupAction<Vec<IpAddr>> {
        self.retrieve_all_by_name_with(inet_host, &[])
    }

    /// Attempts to retrieve all addresses based on the provided host name, with the additional records added to
    /// every query.
    ///
    /// This will always make a request, the cache is not used.
    pub fn retrieve_all_by_name_with(
        &self,
        inet_host: &str,
        additional_records: &[Record],
    ) -> LookupAction<Vec<IpAddr>> {
        self.requester
            .retrieve_all_by_name(Some(inet_host), additional_records)
    }

    /// Attempts to retrieve the records based on the provided question.
    pub fn retrieve_records(&self, question: &Question) -> LookupAction<Vec<Record>> {
        self.retrieve_records_with(question, &[])
    }

    /// Attempts to retrieve the records based on the provided question, with the additional records added to every
    /// query.
    pub fn retrieve_records_with(
        &self,
        question: &Question,
        additional_records: &[Record],
    ) -> LookupAction<Vec<Record>> {
        self.requester
            .retrieve_records(question, additional_records)
    }

    /// Sends a query with the provided question to the first of the [`origins`](Self::origins).
    ///
    /// Unlike [`retrieve_records`](Self::retrieve_records), this sends a single query and returns its response as it
    /// is. Aliases are not followed, the caches and the search domains are not used.
    pub fn request_default(
        &self,
        question: &Question,
    ) -> LookupAction<InteractionCallbackResponse> {
        self.request_default_with(question, Vec::new())
    }

    /// Sends a query with the provided question and additional records to the first of the
    /// [`origins`](Self::origins).
    pub fn request_default_with(
        &self,
        question: &Question,
        additional_records: Vec<Record>,
    ) -> LookupAction<InteractionCallbackResponse> {
        let address = self
            .origins()
            .iter()
            .find_map(InetSocketAddress::socket_addr);
        match address {
            Some(address) => self.execute(address, question, additional_records),
            None => LookupAction::new(CompletableFuture::failed_future(io::Error::new(
                io::ErrorKind::NotFound,
                "There is no server to send the query to",
            ))),
        }
    }

    /// Sends a query with the provided question to the provided address.
    pub fn request(
        &self,
        address: SocketAddr,
        question: &Question,
    ) -> LookupAction<InteractionCallbackResponse> {
        self.execute(address, question, Vec::new())
    }

    /// Sends a query with the provided question and additional records to the provided address.
    pub fn execute(
        &self,
        address: SocketAddr,
        question: &Question,
        additional_records: Vec<Record>,
    ) -> LookupAction<InteractionCallbackResponse> {
        LookupAction::new(
            self.requester
                .request(address, question.clone(), additional_records),
        )
    }

    /// Shuts down this [`OriginManager`] instance instantly, closing all its connections.
    ///
    /// After this command is issued the [`OriginManager`] instance can not be used anymore. This will also clear
    /// its caches.
    pub fn shutdown_now(&self) {
        self.client.shutdown();
        self.requester.address_cache().clear();
        self.requester.cname_cache().clear();
        self.requester.origin_cache().clear();
    }
}
