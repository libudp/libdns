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
use crate::interactions::request::tests::{Fixture, response};
use crate::utils::cache::global_cache_view::GlobalCacheView;
use crate::utils::config::lookup_config::LookupConfig;
use crate::utils::lookups::lookup_policy::LookupPolicy;
use crate::utils::testing::ip;
use libudp::requests::sockactions::SocketAction;
use std::io;
use std::time::Duration;

fn cache() -> Arc<AddressCacheView> {
    let hour = Duration::from_secs(3600);
    Arc::new(AddressCacheView::new(Duration::ZERO, hour, hour).unwrap())
}

fn unknown() -> io::Error {
    io::Error::other(UnknownHostError::new("not found"))
}

fn requester(fixture: &Fixture, cache: &Arc<AddressCacheView>) -> Arc<Requester> {
    let hour = Duration::from_secs(3600);
    Requester::new(
        fixture.client.clone(),
        cache.clone(),
        Arc::new(DefaultOriginProvider::new(&LookupConfig::default())),
        Arc::new(GlobalCacheView::new(Duration::ZERO, hour).unwrap()),
        Arc::new(()),
    )
}

fn fixture() -> Fixture {
    Fixture::configured(|session, _| session.lookup_policy = LookupPolicy::IPV4_ONLY)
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
        let requester = requester(&fixture, &cache());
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
        let requester = requester(&fixture, &cache());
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
        let requester = requester(&fixture, &cache);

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
        let requester = requester(&fixture, &cache);

        let error = requester
            .retrieve_by_name(Some("missing-service"), &[])
            .complete()
            .unwrap_err();

        assert!(crate::errors::unknown_host_error::has_cause(&error));
    }

    #[test]
    fn additional_records() {
        let fixture = fixture();
        let cache = cache();
        cache.cache("example.com", &[], ip("192.0.2.1"), Duration::from_secs(60));
        let requester = requester(&fixture, &cache);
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
        let requester = requester(&fixture, &cache());

        let action = requester.retrieve_all_by_name(Some("example.com"), &[]);
        assert!(action.complete().is_err());

        assert_eq!(released(&fixture), 1);
    }

    #[test]
    fn no_origin() {
        let fixture = fixture();
        let requester = requester(&fixture, &cache());

        let error = requester
            .retrieve_all_by_name(Some("example.com"), &[])
            .complete()
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn send() {
        let fixture = fixture();
        let requester = requester(&fixture, &cache());

        let result = requester.request(server(), question("example.com."), Vec::new());

        let id = fixture.channel.written()[0].xid;
        fixture
            .client
            .manager
            .request(server(), id)
            .unwrap()
            .handle_response(response(id, "example.com."));
        assert_eq!(result.get().unwrap().message().xid, id);
    }
}
