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

use super::*;
use crate::entities::class_code::ClassCode;
use crate::entities::record_type::RecordType;
use crate::errors::unknown_host_error::UnknownHostError;
use crate::hooks::origin_provider::DefaultOriginProvider;
use crate::interactions::request::Transport;
use crate::interactions::request::tests::{Fixture, response};
use crate::utils::cache::global_cache_view::GlobalCacheView;
use crate::utils::config::lookup_config::LookupConfig;
use crate::utils::lookups::lookup_policy::LookupPolicy;
use crate::utils::testing::ip;
use libudp::requests::sockactions::SocketAction;
use std::collections::HashMap;
use std::io;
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
        let fixture =
            Fixture::configured(|session, _| session.lookup_policy = LookupPolicy::IPV6_PREFERRED);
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
            .handle_response(response(id, "example.com."), Transport::Udp);
        assert_eq!(result.get().unwrap().message().xid, id);
    }
}
