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
    inflight: Mutex<Waiters>,
}

/// The queries that are being asked, with the queries that wait for the same answer.
type Waiters = HashMap<QueryKey, Vec<Waiter>>;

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
                promise.fail(error);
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
                promise.fail(copy(&error));
                for waiter in waiters {
                    if timed_out {
                        self.execute_waiter(waiter);
                    } else {
                        WorkTask::new(waiter.listener.clone()).on_failure(&error);
                        waiter.promise.fail(copy(&error));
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
mod tests {
    use super::*;
    use crate::errors::unknown_host_error::UnknownHostError;
    use crate::hooks::connection_listener::ConnectionListener;
    use crate::hooks::origin_provider::DefaultOriginProvider;
    use crate::interactions::request::Transport;
    use crate::interactions::request::tests::{Fixture, response};
    use crate::utils::cache::global_cache_view::GlobalCacheView;
    use crate::utils::config::lookup_config::LookupConfig;
    use crate::utils::lookups::lookup_policy::LookupPolicy;
    use crate::utils::testing::ip;
    use libudp::requests::sockactions::SocketAction;
    use std::net::IpAddr;
    use std::time::Duration;

    const ADDRESS: &str = "10.96.0.42";
    // Mirrors a Kubernetes resolv.conf: the pod's own namespace is the first search domain, so a service in another
    // namespace always yields NXDOMAIN for the first permutation and resolves via the second.
    const SEARCH: [&str; 2] = ["ns1.svc.cluster.local", "svc.cluster.local"];

    #[derive(Default)]
    struct Hosts(HashMap<String, Vec<IpAddr>>);

    impl ElementProvider for Hosts {
        fn element_by_name(&self, name: &str, policy: LookupPolicy) -> Option<IpAddr> {
            self.elements_by_name(name, policy).first().copied()
        }

        fn elements_by_name(&self, name: &str, policy: LookupPolicy) -> Vec<IpAddr> {
            let addresses = self.0.get(name).cloned().unwrap_or_default();
            policy.select(addresses)
        }
    }

    fn cache() -> Arc<AddressCacheView> {
        let hour = Duration::from_secs(3600);
        Arc::new(AddressCacheView::new(Duration::ZERO, hour, hour).unwrap())
    }

    fn unknown() -> io::Error {
        io::Error::other(UnknownHostError::new("not found"))
    }

    fn requester(fixture: &Fixture, hosts: Hosts, cache: &Arc<AddressCacheView>) -> Arc<Requester> {
        let hour = Duration::from_secs(3600);
        Requester::new(
            fixture.client.clone(),
            Arc::new(hosts),
            cache.clone(),
            Arc::new(DefaultOriginProvider::new(&LookupConfig::default())),
            Arc::new(OriginCacheView::new(Duration::ZERO, hour).unwrap()),
            Arc::new(GlobalCacheView::new(Duration::ZERO, hour).unwrap()),
            Arc::new(()),
        )
    }

    fn fixture() -> Fixture {
        Fixture::configured(|session, _| {
            session.lookup_policy = LookupPolicy::IPV4_ONLY;
            session.search = SEARCH.map(str::to_owned).to_vec();
            session.ndots = 5;
        })
    }

    fn question(name: &str) -> Question {
        Question {
            name: name.to_owned(),
            rrtype: RecordType::A,
            rrclass: ClassCode::IN,
        }
    }

    fn server() -> SocketAddr {
        "192.0.2.1:53".parse().unwrap()
    }

    fn released(fixture: &Fixture) -> usize {
        fixture
            .client
            .released
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn merging() -> (Fixture, Arc<Requester>) {
        let fixture = Fixture::configured(|session, _| {
            session.merge_limit = 2;
            session.default_timeout = Some(Duration::from_secs(1));
        });
        let requester = requester(&fixture, Hosts::default(), &cache());
        (fixture, requester)
    }

    fn answer(fixture: &Fixture, name: &str) {
        let id = fixture
            .channel
            .written()
            .iter()
            .rev()
            .find(|message| message.questions[0].name == name)
            .unwrap()
            .xid;
        fixture
            .client
            .manager
            .request(server(), id)
            .unwrap()
            .handle_response(response(id, name, None), Transport::Udp);
    }

    struct Recorder(Arc<Mutex<Vec<&'static str>>>);

    impl ConnectionListener for Recorder {
        fn on_request(&self, _: &mut dyn Work, _: SocketAddr, _: Result<(), &io::Error>) {
            self.0.lock().unwrap().push("request");
        }

        fn on_success(&self, _: &mut dyn Work) {
            self.0.lock().unwrap().push("success");
        }

        fn on_failure(&self, _: &mut dyn Work, _: &io::Error) {
            self.0.lock().unwrap().push("failure");
        }
    }

    fn watch(
        requester: &Arc<Requester>,
        log: &Arc<Mutex<Vec<&'static str>>>,
    ) -> CompletableFuture<InteractionCallbackResponse> {
        let promise = CompletableFuture::new();
        let channel = requester.client().channel().unwrap();
        requester.request_on(
            &channel,
            server(),
            question("example.com."),
            Vec::new(),
            promise.clone(),
            Arc::from(vec![
                Arc::new(Recorder(Arc::clone(log))) as Arc<dyn ConnectionListener>
            ]),
        );
        promise
    }

    mod hosts {
        use super::*;

        #[test]
        fn ip_literal() {
            let fixture = fixture();
            let requester = requester(&fixture, Hosts::default(), &cache());
            for (host, address) in [
                ("192.0.2.1", "192.0.2.1"),
                ("2001:db8::1", "2001:db8::1"),
                ("[2001:db8::1]", "2001:db8::1"),
            ] {
                assert_eq!(
                    requester
                        .retrieve_all_by_name(Some(host), &[])
                        .complete()
                        .unwrap(),
                    [ip(address)]
                );
            }
        }

        #[test]
        fn empty_host() {
            let fixture = fixture();
            let requester = requester(&fixture, Hosts::default(), &cache());
            assert_eq!(
                requester.retrieve_by_name(None, &[]).complete().unwrap(),
                ip("127.0.0.1")
            );
            assert_eq!(
                requester
                    .retrieve_by_name(Some(""), &[])
                    .complete()
                    .unwrap(),
                ip("127.0.0.1")
            );
        }

        #[test]
        fn hosts_first() {
            let fixture = fixture();
            let cache = cache();
            cache.cache("db.internal", &[], ip("192.0.2.9"), Duration::from_secs(60));
            let hosts = Hosts(HashMap::from([(
                "db.internal".to_owned(),
                vec![ip("10.0.0.5"), ip("2001:db8::5")],
            )]));
            let requester = requester(&fixture, hosts, &cache);

            assert_eq!(
                requester
                    .retrieve_all_by_name(Some("db.internal"), &[])
                    .complete()
                    .unwrap(),
                [ip("10.0.0.5")]
            );
        }

        #[test]
        fn idn() {
            let fixture = fixture();
            let cache = cache();
            cache.cache(
                "xn--bcher-kva.example",
                &[],
                ip("192.0.2.9"),
                Duration::from_secs(60),
            );
            let requester = requester(&fixture, Hosts::default(), &cache);

            assert_eq!(
                requester
                    .retrieve_by_name(Some("bücher.example"), &[])
                    .complete()
                    .unwrap(),
                ip("192.0.2.9")
            );
        }

        #[test]
        fn bad_host() {
            let fixture = fixture();
            let requester = requester(&fixture, Hosts::default(), &cache());

            let error = requester
                .retrieve_by_name(Some("a..b"), &[])
                .complete()
                .unwrap_err();

            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }

        #[test]
        fn hosts_records() {
            let fixture =
                Fixture::configured(|session, _| session.lookup_policy = LookupPolicy::UNORDERED);
            let hosts = Hosts(HashMap::from([(
                "db.internal".to_owned(),
                vec![ip("10.0.0.5"), ip("2001:db8::5"), ip("10.0.0.6")],
            )]));
            let requester = requester(&fixture, hosts, &cache());

            let a = requester
                .retrieve_records(&question("db.internal"), &[])
                .complete()
                .unwrap();
            let aaaa = requester
                .retrieve_records(
                    &Question {
                        rrtype: RecordType::AAAA,
                        ..question("db.internal")
                    },
                    &[],
                )
                .complete()
                .unwrap();

            assert_eq!(
                a.iter().filter_map(Record::address).collect::<Vec<_>>(),
                [ip("10.0.0.5"), ip("10.0.0.6")]
            );
            assert_eq!(
                aaaa.iter().filter_map(Record::address).collect::<Vec<_>>(),
                [ip("2001:db8::5")]
            );
            assert!(
                a.iter()
                    .all(|record| record.ttl == 86400 && record.name == "db.internal")
            );
        }
    }

    mod cache {
        use super::*;

        #[test]
        fn policy_order() {
            let fixture = Fixture::configured(|session, _| {
                session.lookup_policy = LookupPolicy::IPV6_PREFERRED
            });
            let cache = cache();
            let ttl = Duration::from_secs(60);
            cache.cache("example.com", &[], ip("192.0.2.1"), ttl);
            cache.cache("example.com", &[], ip("2001:db8::1"), ttl);
            let requester = requester(&fixture, Hosts::default(), &cache);

            assert_eq!(
                requester
                    .retrieve_all_by_name(Some("example.com"), &[])
                    .complete()
                    .unwrap(),
                [ip("2001:db8::1"), ip("192.0.2.1")]
            );
        }

        #[test]
        fn cached_failure() {
            // A negative entry for the hostname that is actually being resolved must keep failing fast.
            let fixture = fixture();
            let cache = cache();
            cache.cache_failure("missing-service", &[], &unknown(), Duration::from_secs(60));
            let requester = requester(&fixture, Hosts::default(), &cache);

            let error = requester
                .retrieve_by_name(Some("missing-service"), &[])
                .complete()
                .unwrap_err();

            assert!(crate::errors::unknown_host_error::has_cause(&error));
        }

        #[test]
        fn search_cache() {
            let fixture = fixture();
            let cache = cache();
            let ttl = Duration::from_secs(60);
            cache.cache_failure("other-service.ns1.svc.cluster.local", &[], &unknown(), ttl);
            cache.cache("other-service.svc.cluster.local", &[], ip(ADDRESS), ttl);
            let requester = requester(&fixture, Hosts::default(), &cache);

            assert_eq!(
                requester.cached("other-service", &[]).unwrap().unwrap(),
                [ip(ADDRESS)]
            );
        }

        #[test]
        fn search_failure() {
            // If a positively cached permutation expired and only a negative entry remains, the remaining search
            // domains and the bare hostname must still be queried.
            let fixture = fixture();
            let cache = cache();
            cache.cache_failure(
                "other-service.ns1.svc.cluster.local",
                &[],
                &unknown(),
                Duration::from_secs(60),
            );
            let requester = requester(&fixture, Hosts::default(), &cache);

            assert!(requester.cached("other-service", &[]).is_none());
        }

        #[test]
        fn search_skipped() {
            let ttl = Duration::from_secs(60);
            let cache = cache();
            cache.cache("name.svc.cluster.local", &[], ip(ADDRESS), ttl);

            let fixture = fixture();
            let requester = requester(&fixture, Hosts::default(), &cache);
            assert!(requester.cached("name.", &[]).is_none());

            let off = Fixture::configured(|session, _| {
                session.search = SEARCH.map(str::to_owned).to_vec();
                session.ndots = 0;
            });
            assert!(
                self::requester(&off, Hosts::default(), &cache)
                    .cached("name", &[])
                    .is_none()
            );
        }

        #[test]
        fn additional_records() {
            let fixture = fixture();
            let cache = cache();
            cache.cache("example.com", &[], ip("192.0.2.1"), Duration::from_secs(60));
            let requester = requester(&fixture, Hosts::default(), &cache);
            let additional_records = [Record::opt(1232, 0, 0, 0, Vec::new())];

            assert!(
                requester
                    .cached("example.com", &additional_records)
                    .is_none()
            );
        }
    }

    mod queries {
        use super::*;

        #[test]
        fn release_lookup() {
            let fixture = fixture();
            let requester = requester(&fixture, Hosts::default(), &cache());

            let action = requester.retrieve_all_by_name(Some("example.com"), &[]);
            assert!(action.complete().is_err());

            assert_eq!(released(&fixture), 1);
        }

        #[test]
        fn no_origin() {
            let fixture = fixture();
            let requester = requester(&fixture, Hosts::default(), &cache());

            let error = requester
                .retrieve_all_by_name(Some("example.com"), &[])
                .complete()
                .unwrap_err();

            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }

        #[test]
        fn send() {
            let fixture = fixture();
            let requester = requester(&fixture, Hosts::default(), &cache());

            let result = requester.request(server(), question("example.com."), Vec::new());

            let id = fixture.channel.written()[0].xid;
            fixture
                .client
                .manager
                .request(server(), id)
                .unwrap()
                .handle_response(response(id, "example.com.", None), Transport::Udp);
            assert_eq!(result.get().unwrap().message().xid, id);
        }

        #[test]
        fn casing() {
            let fixture = Fixture::configured(|_, socket| socket.casing_checks_enabled = true);
            let requester = requester(&fixture, Hosts::default(), &cache());
            let name = "abcdefghijklmnopqrstuvwxyz.example.";

            requester.request(server(), question(name), Vec::new());

            let sent = &fixture.channel.written()[0].questions[0].name;
            assert!(sent.eq_ignore_ascii_case(name));
            assert_ne!(sent, name);
        }
    }

    mod merging {
        use super::*;

        #[test]
        fn merge_once() {
            let (fixture, requester) = merging();
            let first = requester.request(server(), question("example.com."), Vec::new());
            let second = requester.request(server(), question("EXAMPLE.com"), Vec::new());
            assert_eq!(fixture.channel.written().len(), 1);

            answer(&fixture, "example.com.");

            let id = fixture.channel.written()[0].xid;
            assert_eq!(first.get().unwrap().message().xid, id);
            assert_eq!(second.get().unwrap().message().xid, id);
            requester.request(server(), question("example.com."), Vec::new());
            assert_eq!(fixture.channel.written().len(), 2);
        }

        #[test]
        fn waiter_success() {
            let (fixture, requester) = merging();
            let log = Arc::new(Mutex::new(Vec::new()));
            watch(&requester, &log);
            let waiting = watch(&requester, &log);
            assert_eq!(*log.lock().unwrap(), ["request"]);

            answer(&fixture, "example.com.");

            waiting.get().unwrap();
            assert_eq!(*log.lock().unwrap(), ["request", "success"]);
        }

        #[test]
        fn waiter_failure() {
            let (fixture, requester) = merging();
            let log = Arc::new(Mutex::new(Vec::new()));
            watch(&requester, &log);
            let waiting = watch(&requester, &log);

            let id = fixture.channel.written()[0].xid;
            let request = fixture.client.manager.request(server(), id).unwrap();
            request.on_failure("failed", Some(io::Error::other("broken")));

            assert!(waiting.get().is_err());
            assert_eq!(*log.lock().unwrap(), ["request", "failure"]);
        }

        #[test]
        fn no_merge() {
            let (fixture, requester) = merging();
            requester.request(server(), question("example.com."), Vec::new());
            requester.request(
                server(),
                Question {
                    rrtype: RecordType::AAAA,
                    ..question("example.com.")
                },
                Vec::new(),
            );
            requester.request(server(), question("example.net."), Vec::new());
            requester.request(
                server(),
                question("example.com."),
                vec![Record::opt(1232, 0, 0, 0, Vec::new())],
            );

            assert_eq!(fixture.channel.written().len(), 4);
        }

        #[test]
        fn merge_limit() {
            let (fixture, requester) = merging();
            for name in ["a.example.", "b.example.", "c.example."] {
                requester.request(server(), question(name), Vec::new());
            }
            let late = requester.request(server(), question("c.example."), Vec::new());

            assert_eq!(fixture.channel.written().len(), 4);
            assert!(!late.is_done());
        }

        #[test]
        fn cancel() {
            for cancel_first in [true, false] {
                let (fixture, requester) = merging();
                let first = requester.request(server(), question("example.com."), Vec::new());
                let second = requester.request(server(), question("example.com."), Vec::new());
                let (cancelled, live) = if cancel_first {
                    (&first, &second)
                } else {
                    (&second, &first)
                };
                assert!(cancelled.cancel());

                answer(&fixture, "example.com.");

                assert!(live.get().is_ok());
                assert!(cancelled.is_cancelled());
            }
        }

        #[test]
        fn waiter_error() {
            let (fixture, requester) = merging();
            let first = requester.request(server(), question("example.com."), Vec::new());
            let second = requester.request(server(), question("example.com."), Vec::new());
            let id = fixture.channel.written()[0].xid;

            fixture
                .client
                .manager
                .request(server(), id)
                .unwrap()
                .on_failure("boom", None);

            assert!(first.get().is_err());
            assert!(second.get().is_err());
            assert_eq!(fixture.channel.written().len(), 1);
        }

        #[test]
        fn waiter_retry() {
            let (fixture, requester) = merging();
            let first = requester.request(server(), question("example.com."), Vec::new());
            let second = requester.request(server(), question("example.com."), Vec::new());

            fixture.channel.run_tasks();

            assert_eq!(first.get().unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(!second.is_done());
            assert_eq!(fixture.channel.written().len(), 2);
            answer(&fixture, "example.com.");
            assert!(second.get().is_ok());
        }
    }
}
