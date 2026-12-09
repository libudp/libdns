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

use crate::entities::class_code::ClassCode;
use crate::entities::message::Question;
use crate::entities::record::Record;
use crate::entities::record_type::RecordType;
use crate::hooks::element_provider::ElementProvider;
use crate::hooks::listener_proxy::ListenerProxy;
use crate::hooks::origin_provider::OriginProvider;
use crate::hooks::work::{Chain, Work, WorkTask, empty};
use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
use crate::interactions::request::{Channel, Client, Request};
use crate::utils::cache::address_cache_view::AddressCacheView;
use crate::utils::cache::global_cache_view::GlobalCacheView;
use crate::utils::cache::origin_cache_view::OriginCacheView;
use crate::utils::lock::lock;
use crate::utils::name;
use libudp::utils::concurrent::CompletableFuture;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct QueryKey {
    name: String,
    rrtype: RecordType,
    rrclass: ClassCode,
}

impl QueryKey {
    fn of(question: &Question) -> Self {
        Self {
            name: name::normalize(&question.name).into_owned(),
            rrtype: question.rrtype,
            rrclass: question.rrclass,
        }
    }
}

struct Waiter {
    channel: Arc<dyn Channel>,
    address: SocketAddr,
    question: Question,
    promise: CompletableFuture<InteractionCallbackResponse>,
    listener: Chain,
}

pub(crate) struct Requester {
    client: Arc<dyn Client>,
    element_provider: Arc<dyn ElementProvider>,
    address_cache: Arc<AddressCacheView>,
    origin_provider: Arc<dyn OriginProvider>,
    origin_cache: Arc<OriginCacheView>,
    cname_cache: Arc<GlobalCacheView>,
    listener_proxy: Arc<dyn ListenerProxy>,
    inflight: Mutex<HashMap<QueryKey, Vec<Waiter>>>,
}

mod addresses;

impl Requester {
    pub(crate) fn new(
        client: Arc<dyn Client>,
        element_provider: Arc<dyn ElementProvider>,
        address_cache: Arc<AddressCacheView>,
        origin_provider: Arc<dyn OriginProvider>,
        origin_cache: Arc<OriginCacheView>,
        cname_cache: Arc<GlobalCacheView>,
        listener_proxy: Arc<dyn ListenerProxy>,
    ) -> Arc<Self> {
        Arc::new(Self {
            client,
            element_provider,
            address_cache,
            origin_provider,
            origin_cache,
            cname_cache,
            listener_proxy,
            inflight: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn listener_proxy(&self) -> &Arc<dyn ListenerProxy> {
        &self.listener_proxy
    }

    pub(crate) fn element_provider(&self) -> &Arc<dyn ElementProvider> {
        &self.element_provider
    }

    pub(crate) fn client(&self) -> &Arc<dyn Client> {
        &self.client
    }

    pub(crate) fn address_cache(&self) -> &AddressCacheView {
        &self.address_cache
    }

    pub(crate) fn origin_provider(&self) -> &Arc<dyn OriginProvider> {
        &self.origin_provider
    }

    pub(crate) fn origin_cache(&self) -> &OriginCacheView {
        &self.origin_cache
    }

    pub(crate) fn cname_cache(&self) -> &GlobalCacheView {
        &self.cname_cache
    }

    pub(crate) fn request(
        self: &Arc<Self>,
        address: SocketAddr,
        question: Question,
        additional_records: Vec<Record>,
    ) -> CompletableFuture<InteractionCallbackResponse> {
        let promise = CompletableFuture::new();
        match self.client.channel() {
            Ok(channel) => {
                self.release_when_done(&promise, &channel);
                self.request_on(
                    &channel,
                    address,
                    question,
                    additional_records,
                    promise.clone(),
                    empty(),
                );
            }
            Err(error) => {
                promise.complete_exceptionally(error);
            }
        }
        promise
    }

    fn release_when_done<T: Send + 'static>(
        &self,
        promise: &CompletableFuture<T>,
        channel: &Arc<dyn Channel>,
    ) {
        let (client, channel) = (Arc::clone(&self.client), Arc::clone(channel));
        promise.when_complete(move |_| client.release(&channel));
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request_on(
        self: &Arc<Self>,
        channel: &Arc<dyn Channel>,
        address: SocketAddr,
        question: Question,
        additional_records: Vec<Record>,
        promise: CompletableFuture<InteractionCallbackResponse>,
        listener: Chain,
    ) {
        let merge_limit = self.client.session_config().merge_limit;
        if merge_limit > 0 && additional_records.is_empty() {
            let key = QueryKey::of(&question);
            let mut inflight = lock(&self.inflight);
            if let Some(waiters) = inflight.get_mut(&key) {
                // We have a query / response inflight, let's just cascade on it to reduce the network traffic.
                waiters.push(Waiter {
                    channel: Arc::clone(channel),
                    address,
                    question,
                    promise,
                    listener,
                });
                return;
            }
            if inflight.len() < merge_limit {
                inflight.insert(key.clone(), Vec::new());
                drop(inflight);
                let merged = self.merge(key, promise);
                self.execute(
                    channel,
                    address,
                    question,
                    additional_records,
                    merged,
                    listener,
                );
                return;
            }
        }
        self.execute(
            channel,
            address,
            question,
            additional_records,
            promise,
            listener,
        );
    }

    fn merge(
        self: &Arc<Self>,
        key: QueryKey,
        promise: CompletableFuture<InteractionCallbackResponse>,
    ) -> CompletableFuture<InteractionCallbackResponse> {
        let inflight = CompletableFuture::new();
        let (this, outcome) = (Arc::clone(self), inflight.clone());
        inflight.when_complete(move |_| this.handle_merge(&key, &outcome, &promise));
        inflight
    }

    fn handle_merge(
        &self,
        key: &QueryKey,
        inflight: &CompletableFuture<InteractionCallbackResponse>,
        promise: &CompletableFuture<InteractionCallbackResponse>,
    ) {
        let waiters = lock(&self.inflight).remove(key).unwrap_or_default();
        match inflight.get() {
            Ok(response) => {
                for waiter in waiters {
                    WorkTask::new(waiter.listener.clone()).on_success();
                    waiter.promise.complete(response.clone());
                }
                promise.complete(response);
            }
            Err(error) => {
                let timed_out = error.kind() == io::ErrorKind::TimedOut;
                promise.complete_exceptionally(copy(&error));
                for waiter in waiters {
                    if timed_out {
                        self.execute_waiter(waiter);
                    } else {
                        WorkTask::new(waiter.listener.clone()).on_failure(&error);
                        waiter.promise.complete_exceptionally(copy(&error));
                    }
                }
            }
        }
    }

    fn execute_waiter(&self, waiter: Waiter) {
        self.execute(
            &waiter.channel,
            waiter.address,
            waiter.question,
            Vec::new(),
            waiter.promise,
            waiter.listener,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        channel: &Arc<dyn Channel>,
        address: SocketAddr,
        question: Question,
        additional_records: Vec<Record>,
        promise: CompletableFuture<InteractionCallbackResponse>,
        listener: Chain,
    ) {
        let question = if self.client.socket_config().casing_checks_enabled {
            Question {
                name: name::randomize_case(&question.name),
                ..question
            }
        } else {
            question
        };
        Request::new(
            Arc::clone(&self.client),
            Arc::clone(channel),
            address,
            question,
            additional_records,
            promise,
            listener,
        )
        .execute();
    }
}

fn copy(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}

#[cfg(test)]
mod tests;
