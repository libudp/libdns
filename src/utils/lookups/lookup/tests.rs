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
use crate::entities::record::RData;
use crate::errors::unknown_host_error::has_cause;
use crate::hooks::connection_listener::ConnectionListener;
use crate::hooks::default_element_provider::DefaultElementProvider;
use crate::hooks::listener_proxy::ListenerProxy;
use crate::hooks::origin_provider::DefaultOriginProvider;
use crate::interactions::request::Transport;
use crate::interactions::request::tests::Fixture;
use crate::utils::cache::address_cache_view::AddressCacheView;
use crate::utils::cache::origin_cache_view::OriginCacheView;
use crate::utils::config::client_config::SessionConfig;
use crate::utils::config::lookup_config::LookupConfig;
use crate::utils::lookups::lookup_policy::LookupPolicy;
use crate::utils::testing::ip;
use libudp::requests::sockactions::SocketAction;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const FIRST: &str = "192.0.2.1:53";
const SECOND: &str = "192.0.2.2:53";

struct Setup {
    fixture: Fixture,
    requester: Arc<Requester>,
}

fn setup(origins: &[&str], configure: impl FnOnce(&mut SessionConfig)) -> Setup {
    setup_with(origins, configure, Arc::new(()))
}

fn setup_with(
    origins: &[&str],
    configure: impl FnOnce(&mut SessionConfig),
    listeners: Arc<dyn ListenerProxy>,
) -> Setup {
    let fixture = Fixture::configured(|session, _| {
        session.lookup_policy = LookupPolicy::IPV4_ONLY;
        session.default_timeout = Some(Duration::from_secs(1));
        session.attempts = 1;
        configure(session);
    });
    let config = LookupConfig {
        origins: origins
            .iter()
            .map(|origin| origin.parse().unwrap())
            .collect(),
        ..LookupConfig::default()
    };
    let hour = Duration::from_secs(3600);
    let requester = Requester::new(
        fixture.client.clone(),
        Arc::new(DefaultElementProvider::parse("")),
        Arc::new(AddressCacheView::new(Duration::ZERO, hour, hour).unwrap()),
        Arc::new(DefaultOriginProvider::new(&config)),
        Arc::new(OriginCacheView::new(Duration::ZERO, hour).unwrap()),
        Arc::new(GlobalCacheView::new(Duration::ZERO, hour).unwrap()),
        listeners,
    );
    Setup { fixture, requester }
}

impl Setup {
    fn sent(&self) -> Vec<(SocketAddr, Message)> {
        let writes = self.fixture.channel.writes.lock().unwrap();
        writes
            .iter()
            .map(|(server, message)| (*server, message.clone()))
            .collect()
    }

    fn reply(&self, n: usize, build: impl FnOnce(&mut Message)) {
        let (server, query) = self.sent().swap_remove(n);
        let mut message = Message {
            xid: query.xid,
            response: true,
            questions: query.questions.clone(),
            ..Message::default()
        };
        build(&mut message);
        let local = "192.0.2.9:4000".parse().unwrap();
        let response = InteractionCallbackResponse::new(message, local, Some(server));
        let request = self
            .fixture
            .client
            .manager
            .request(server, query.xid)
            .unwrap();
        request.handle_response(response, Transport::Udp);
    }

    fn names(&self) -> Vec<(String, RecordType)> {
        self.sent()
            .iter()
            .map(|(_, query)| (query.questions[0].name.clone(), query.questions[0].rrtype))
            .collect()
    }
}

fn server(address: &str) -> SocketAddr {
    address.parse().unwrap()
}

fn record(name: &str, rdata: RData) -> Record {
    let rrtype = match &rdata {
        RData::A(_) => RecordType::A,
        RData::Ns(_) => RecordType::NS,
        RData::Cname(_) => RecordType::CNAME,
        RData::Soa { .. } => RecordType::SOA,
        RData::Mx { .. } => RecordType::MX,
        _ => unreachable!(),
    };
    Record {
        name: name.to_owned(),
        rrtype,
        rrclass: ClassCode::IN,
        ttl: 60,
        rdata,
    }
}

fn a(name: &str, address: &str) -> Record {
    let IpAddr::V4(address) = ip(address) else {
        unreachable!()
    };
    record(name, RData::A(address))
}

fn soa(zone: &str) -> Record {
    record(
        zone,
        RData::Soa {
            mname: "ns.example.".to_owned(),
            rname: "root.example.".to_owned(),
            serial: 1,
            refresh: 1,
            retry: 1,
            expire: 1,
            min: 30,
        },
    )
}

fn nxdomain(message: &mut Message) {
    message.rcode = ResponseCode::NXDOMAIN;
    message.authoritative = true;
    message.authority = vec![soa("example.com.")];
}

struct Recorder {
    number: usize,
    log: Arc<Mutex<Vec<String>>>,
}

impl Recorder {
    fn note(&self, event: String) {
        self.log
            .lock()
            .unwrap()
            .push(format!("{}:{event}", self.number));
    }
}

impl ConnectionListener for Recorder {
    fn on_request(&self, _: &mut dyn Work, _: SocketAddr, result: Result<(), &io::Error>) {
        self.note(format!(
            "request {}",
            if result.is_ok() { "ok" } else { "err" }
        ));
    }

    fn on_cancelled(&self, _: &mut dyn Work, remaining: Option<usize>) {
        self.note(format!("cancelled {remaining:?}"));
    }

    fn on_success(&self, _: &mut dyn Work) {
        self.note("success".to_owned());
    }

    fn on_failure(&self, _: &mut dyn Work, cause: &io::Error) {
        self.note(format!("failure {:?}", cause.kind()));
    }

    fn on_error_response(&self, _: &mut dyn Work, code: ResponseCode) {
        self.note(format!("error {code:?}"));
    }

    fn on_channel_update_parent(&self, _: &mut dyn Work, addresses: &[InetSocketAddress]) {
        self.note(format!("parent {}", addresses.len()));
    }

    fn on_update_global_name(&self, _: &mut dyn Work, question: &Question) {
        self.note(format!("name {}", question.name));
    }
}

fn recording(
    origins: &[&str],
    configure: impl FnOnce(&mut SessionConfig),
) -> (Setup, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (count, written) = (AtomicU64::new(0), Arc::clone(&log));
    let provider = move |_: &Question| -> Vec<Arc<dyn ConnectionListener>> {
        vec![Arc::new(Recorder {
            number: count.fetch_add(1, Ordering::Relaxed) as usize,
            log: Arc::clone(&written),
        })]
    };
    (setup_with(origins, configure, Arc::new(provider)), log)
}

fn events(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

struct Rejecting(IpAddr);

impl ConnectionListener for Rejecting {
    fn filter(&self, _: &mut dyn Work, address: IpAddr) -> bool {
        address != self.0
    }
}

struct Tag(&'static str, Arc<Mutex<Vec<&'static str>>>, bool);

impl ConnectionListener for Tag {
    fn on_success(&self, work: &mut dyn Work) {
        self.1.lock().unwrap().push(self.0);
        if self.2 {
            work.on_success();
        }
    }
}

struct Answering;

impl ConnectionListener for Answering {
    fn write(&self, work: &mut dyn Work, _: &mut Question) {
        work.on_reply(vec![a("example.com.", "192.0.2.9")]);
    }
}

struct Rewriting;

impl ConnectionListener for Rewriting {
    fn read(&self, work: &mut dyn Work, message: &mut Message) {
        for record in &mut message.answers {
            record.rdata = RData::A("192.0.2.99".parse().unwrap());
        }
        work.read(message);
    }
}

mod listeners {
    use super::*;

    #[test]
    fn listener_events() {
        let answer = |message: &mut Message| message.answers = vec![a("example.com.", "192.0.2.7")];

        // The first server answers.
        let (setup, log) = recording(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, answer);
        action.complete().unwrap();
        assert_eq!(events(&log), ["0:request ok", "0:success"]);

        // The first server is silent, the second one answers.
        let (setup, log) = recording(&[FIRST, SECOND], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.fixture.channel.run_tasks();
        setup.reply(1, answer);
        action.complete().unwrap();
        assert_eq!(
            events(&log),
            [
                "0:request ok",
                "0:failure TimedOut",
                "1:request ok",
                "1:success"
            ]
        );

        // The first server fails, the second one answers.
        let (setup, log) = recording(&[FIRST, SECOND], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| message.rcode = ResponseCode::SERVFAIL);
        setup.reply(1, answer);
        action.complete().unwrap();
        assert_eq!(
            events(&log),
            [
                "0:request ok",
                "0:error SERVFAIL",
                "1:request ok",
                "1:success"
            ]
        );
    }

    #[test]
    fn listener_sees_nxdomain() {
        let (setup, log) = recording(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, nxdomain);

        assert!(action.complete().is_err());
        assert_eq!(events(&log), ["0:request ok", "0:failure NotFound"]);
    }

    #[test]
    fn listener_sees_referral() {
        let (setup, log) = recording(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| {
            message.authority = vec![record(
                "example.com.",
                RData::Ns("ns1.example.com.".to_owned()),
            )];
            message.additional = vec![a("ns1.example.com.", "192.0.2.53")];
        });
        setup.reply(1, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        action.complete().unwrap();
        assert_eq!(
            events(&log),
            ["0:request ok", "0:parent 1", "1:request ok", "1:success"]
        );
    }

    #[test]
    fn listener_sees_alias() {
        let (setup, log) = recording(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("www.example.com"), &[]);
        setup.reply(0, |message| {
            message.answers = vec![record(
                "www.example.com.",
                RData::Cname("cdn.example.net.".to_owned()),
            )];
        });
        setup.reply(1, |message| {
            message.answers = vec![a("cdn.example.net.", "192.0.2.9")]
        });

        action.complete().unwrap();
        assert_eq!(
            events(&log),
            [
                "0:request ok",
                "0:success",
                "0:name cdn.example.net.",
                "1:request ok",
                "1:success"
            ]
        );
    }

    #[test]
    fn listener_sees_cancel() {
        let (setup, log) = recording(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        action.cancel();
        setup.reply(0, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        assert_eq!(events(&log), ["0:request ok", "0:cancelled Some(15)"]);
    }

    #[test]
    fn filters_rejected_address() {
        let provider = |_: &Question| -> Vec<Arc<dyn ConnectionListener>> {
            vec![Arc::new(Rejecting(ip("192.0.2.7")))]
        };
        let setup = setup_with(&[FIRST], |_| {}, Arc::new(provider));
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| {
            message.answers = vec![
                a("example.com.", "192.0.2.7"),
                a("example.com.", "192.0.2.8"),
            ]
        });

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.8")]);
        assert_eq!(
            setup.requester.cached("example.com", &[]).unwrap().unwrap(),
            [ip("192.0.2.8")]
        );
    }

    #[test]
    fn chain_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let written = Arc::clone(&log);
        let provider = move |_: &Question| -> Vec<Arc<dyn ConnectionListener>> {
            vec![
                Arc::new(Tag("first", Arc::clone(&written), true)),
                Arc::new(Tag("second", Arc::clone(&written), true)),
            ]
        };
        let setup = setup_with(&[FIRST], |_| {}, Arc::new(provider));
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        action.complete().unwrap();
        assert_eq!(*log.lock().unwrap(), ["first", "second"]);
    }

    #[test]
    fn chain_stop() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let written = Arc::clone(&log);
        let provider = move |_: &Question| -> Vec<Arc<dyn ConnectionListener>> {
            vec![
                Arc::new(Tag("first", Arc::clone(&written), false)),
                Arc::new(Tag("second", Arc::clone(&written), true)),
            ]
        };
        let setup = setup_with(&[FIRST], |_| {}, Arc::new(provider));
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        action.complete().unwrap();
        assert_eq!(*log.lock().unwrap(), ["first"]);
    }

    #[test]
    fn listener_reply() {
        let provider =
            |_: &Question| -> Vec<Arc<dyn ConnectionListener>> { vec![Arc::new(Answering)] };
        let setup = setup_with(&[FIRST], |_| {}, Arc::new(provider));
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        assert!(setup.sent().is_empty());
        assert_eq!(action.complete().unwrap(), [ip("192.0.2.9")]);
    }

    #[test]
    fn changed_response() {
        let provider =
            |_: &Question| -> Vec<Arc<dyn ConnectionListener>> { vec![Arc::new(Rewriting)] };
        let setup = setup_with(&[FIRST], |_| {}, Arc::new(provider));
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.99")]);
    }
}

mod servers {
    use super::*;

    #[test]
    fn silence() {
        let setup = setup(&[FIRST, SECOND], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.fixture.channel.run_tasks();

        assert_eq!(setup.sent().len(), 2);
        assert_eq!(setup.sent()[1].0, server(SECOND));
        setup.reply(1, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });
        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
    }

    #[test]
    fn error_response() {
        let setup = setup(&[FIRST, SECOND], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.reply(0, |message| message.rcode = ResponseCode::SERVFAIL);
        assert_eq!(setup.sent()[1].0, server(SECOND));
        setup.reply(1, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
    }

    #[test]
    fn nonexistent_host() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.reply(0, nxdomain);

        let error = action.complete().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            !has_cause(&error),
            "the host is not known, which is no failure of the transport"
        );
        let cached = setup
            .requester
            .cached("example.com", &[])
            .unwrap()
            .unwrap_err();
        assert_eq!(cached.kind(), io::ErrorKind::NotFound);
        assert_eq!(setup.sent().len(), 1);
    }

    #[test]
    fn transport_failure() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.fixture.channel.run_tasks();

        let error = action.complete().unwrap_err();
        assert!(has_cause(&error), "a timeout says nothing about the host");
        // The failure is kept for a short time, RFC 9520.
        assert!(setup.requester.cached("example.com", &[]).unwrap().is_err());

        let uncached = super::setup(&[FIRST], |session| session.failure_expiry = Duration::ZERO);
        let action = uncached
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        uncached.fixture.channel.run_tasks();
        assert!(action.complete().is_err());
        assert!(uncached.requester.cached("example.com", &[]).is_none());
    }

    #[test]
    fn attempts() {
        let setup = setup(&[FIRST, SECOND], |session| session.attempts = 2);
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.fixture.channel.run_tasks();
        setup.fixture.channel.run_tasks();
        let servers: Vec<String> = setup
            .sent()
            .iter()
            .map(|(server, _)| server.to_string())
            .collect();
        assert_eq!(servers, [FIRST, SECOND, FIRST]);
        setup.reply(2, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
    }

    #[test]
    fn negative_answer_is_final() {
        let setup = setup(&[FIRST, SECOND], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| message.authority = vec![soa("example.com.")]);

        assert!(action.complete().is_err());
        assert_eq!(setup.sent().len(), 1, "the second server is not asked");
        assert!(setup.requester.cached("example.com", &[]).unwrap().is_err());
    }

    #[test]
    fn negative_answer_of_one_type_only() {
        let both = |session: &mut SessionConfig| {
            session.lookup_policy = LookupPolicy::UNORDERED;
            session.failure_expiry = Duration::ZERO;
        };

        // No A record says nothing about the AAAA records, which timed out.
        let setup = setup(&[FIRST], both);
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| message.authority = vec![soa("example.com.")]);
        setup.fixture.channel.run_tasks();
        assert!(action.complete().is_err());
        assert!(setup.requester.cached("example.com", &[]).is_none());

        // A name that does not exist has no records of any type.
        let setup = super::setup(&[FIRST], both);
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, nxdomain);
        setup.fixture.channel.run_tasks();
        assert!(action.complete().is_err());
        assert!(setup.requester.cached("example.com", &[]).unwrap().is_err());
    }

    #[test]
    fn name_error_behind_alias() {
        let setup = setup(&[FIRST, SECOND], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("www.example.org"), &[]);
        setup.reply(0, |message| {
            message.rcode = ResponseCode::NXDOMAIN;
            message.answers = vec![record(
                "www.example.org.",
                RData::Cname("www.example.com.".to_owned()),
            )];
            message.authority = vec![soa("example.com.")];
        });

        assert!(action.complete().is_err());
        assert_eq!(setup.sent().len(), 1, "the second server is not asked");
        assert!(
            setup
                .requester
                .cached("www.example.org", &[])
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn upward_referral() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| {
            message.authority = vec![record(".", RData::Ns("a.root-servers.net.".to_owned()))];
            message.additional = vec![a("a.root-servers.net.", "198.41.0.4")];
        });

        assert!(action.complete().is_err());
        assert_eq!(setup.sent().len(), 1, "the root servers are not asked");
    }

    #[test]
    fn authoritative_answer_is_no_referral() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);
        setup.reply(0, |message| {
            message.authoritative = true;
            message.authority = vec![record(
                "example.com.",
                RData::Ns("ns1.example.com.".to_owned()),
            )];
            message.additional = vec![a("ns1.example.com.", "192.0.2.53")];
        });

        assert!(action.complete().is_err());
        assert_eq!(setup.sent().len(), 1);
    }

    #[test]
    fn localhost_is_never_asked() {
        let setup = setup(&[FIRST], |_| {});
        for rrtype in [RecordType::MX, RecordType::AAAA] {
            let question = Question {
                name: "localhost.".to_owned(),
                rrtype,
                rrclass: ClassCode::IN,
            };
            let result = setup.requester.retrieve_records(&question, &[]).complete();
            if rrtype == RecordType::AAAA {
                // The type of the question decides, not the IPv4 only policy of the setup.
                let records = result.unwrap();
                assert_eq!(records[0].address(), Some(ip("::1")));
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
            }
        }
        assert!(setup.sent().is_empty());
    }

    #[test]
    fn cache_in_search_order() {
        let setup = setup(&[FIRST], |session| {
            session.search = vec!["corp.example.".to_owned()];
        });
        let hour = Duration::from_secs(3600);
        let cache = setup.requester.address_cache();
        cache.cache("db.example.corp.example.", &[], ip("192.0.2.1"), hour);

        // A name with enough dots is first asked as it is.
        assert!(setup.requester.cached("db.example", &[]).is_none());

        let error = io::Error::new(io::ErrorKind::NotFound, UnknownHostError::new("db.example"));
        cache.cache_failure("db.example", &[], &error, hour);
        assert_eq!(
            setup.requester.cached("db.example", &[]).unwrap().unwrap(),
            [ip("192.0.2.1")]
        );
    }

    #[test]
    fn query_limit() {
        let setup = setup(&[FIRST, SECOND, "192.0.2.3:53"], |session| {
            session.max_query_count = Some(2)
        });
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.fixture.channel.run_tasks();
        setup.fixture.channel.run_tasks();

        assert_eq!(setup.sent().len(), 2);
        assert!(action.complete().is_err());
    }
}

mod chains {
    use super::*;

    #[test]
    fn host_address() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        assert_eq!(setup.sent().len(), 1);
        assert_eq!(setup.sent()[0].0, server(FIRST));
        setup.reply(0, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
        assert_eq!(
            setup.requester.cached("example.com", &[]).unwrap().unwrap(),
            [ip("192.0.2.7")]
        );
    }

    #[test]
    fn policy_types() {
        let setup = setup(&[FIRST], |session| {
            session.lookup_policy = LookupPolicy::UNORDERED
        });
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        assert_eq!(
            setup.names(),
            [
                ("example.com.".to_owned(), RecordType::A),
                ("example.com.".to_owned(), RecordType::AAAA)
            ]
        );
        setup.reply(0, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });
        assert!(!action.is_done());
        setup.reply(1, |_| {});

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
    }

    #[test]
    fn alias() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("www.example.com"), &[]);

        setup.reply(0, |message| {
            message.answers = vec![
                record(
                    "www.example.com.",
                    RData::Cname("cdn.example.com.".to_owned()),
                ),
                a("cdn.example.com.", "192.0.2.9"),
            ];
        });

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.9")]);
        assert_eq!(setup.sent().len(), 1);
    }

    #[test]
    fn alias_target() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("www.example.com"), &[]);

        setup.reply(0, |message| {
            message.answers = vec![record(
                "www.example.com.",
                RData::Cname("cdn.example.net.".to_owned()),
            )];
        });

        assert_eq!(
            setup.names()[1],
            ("cdn.example.net.".to_owned(), RecordType::A)
        );
        setup.reply(1, |message| {
            message.answers = vec![a("cdn.example.net.", "192.0.2.9")]
        });
        assert_eq!(action.complete().unwrap(), [ip("192.0.2.9")]);
    }

    #[test]
    fn referral() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.reply(0, |message| {
            message.authority = vec![record(
                "example.com.",
                RData::Ns("ns1.example.com.".to_owned()),
            )];
            message.additional = vec![a("ns1.example.com.", "192.0.2.53")];
        });

        assert_eq!(setup.sent().len(), 2);
        assert_eq!(setup.sent()[1].0, server("192.0.2.53:53"));
        setup.reply(1, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });
        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
        let cached = setup
            .requester
            .origin_cache()
            .elements_by_name("example.com.");
        assert_eq!(cached.len(), 1);
    }

    #[test]
    fn glue_configured() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.reply(0, |message| {
            message.authority = vec![record(
                "example.com.",
                RData::Ns("ns.example.net.".to_owned()),
            )];
            message.additional = vec![a("ns.example.net.", "192.0.2.53")];
        });

        assert_eq!(setup.sent().len(), 2);
        assert_eq!(setup.sent()[1].0, server("192.0.2.53:53"));
        assert_eq!(setup.names()[1].0, "example.com.");
        setup.reply(1, |message| {
            message.answers = vec![a("example.com.", "192.0.2.7")]
        });
        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
    }

    #[test]
    fn glue_referred() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        setup.reply(0, |message| {
            message.authority = vec![record("com.", RData::Ns("a.gtld.com.".to_owned()))];
            message.additional = vec![a("a.gtld.com.", "192.0.2.60")];
        });
        assert_eq!(setup.sent()[1].0, server("192.0.2.60:53"));
        setup.reply(1, |message| {
            message.authority = vec![record(
                "example.com.",
                RData::Ns("ns.example.net.".to_owned()),
            )];
            message.additional = vec![a("ns.example.net.", "192.0.2.53")];
        });

        assert_eq!(
            setup.names()[2],
            ("ns.example.net.".to_owned(), RecordType::A)
        );
        assert!(!action.is_done());
    }

    #[test]
    fn glueless() {
        let setup = setup(&[FIRST], |_| {});
        let action = setup
            .requester
            .retrieve_all_by_name(Some("www.example.com"), &[]);

        setup.reply(0, |message| {
            message.authority = vec![record(
                "example.com.",
                RData::Ns("ns.example.net.".to_owned()),
            )];
        });

        assert_eq!(
            setup.names()[1],
            ("ns.example.net.".to_owned(), RecordType::A)
        );
        assert_eq!(setup.sent()[1].0, server(FIRST));
        assert!(!action.is_done());
        setup.reply(1, |message| {
            message.answers = vec![a("ns.example.net.", "192.0.2.77")]
        });

        assert_eq!(setup.sent()[2].0, server("192.0.2.77:53"));
        assert_eq!(
            setup.names()[2],
            ("www.example.com.".to_owned(), RecordType::A)
        );
        setup.reply(2, |message| {
            message.answers = vec![a("www.example.com.", "192.0.2.7")]
        });
        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
    }

    #[test]
    fn search_order() {
        let setup = setup(&[FIRST], |session| {
            session.search = vec![
                "ns1.svc.cluster.local".to_owned(),
                "svc.cluster.local".to_owned(),
            ];
            session.ndots = 5;
        });
        let action = setup.requester.retrieve_all_by_name(Some("db"), &[]);

        assert_eq!(setup.names()[0].0, "db.ns1.svc.cluster.local.");
        setup.reply(0, |message| {
            message.rcode = ResponseCode::NXDOMAIN;
            message.authoritative = true;
        });
        assert_eq!(setup.names()[1].0, "db.svc.cluster.local.");
        setup.reply(1, |message| {
            message.answers = vec![a("db.svc.cluster.local.", "10.96.0.42")]
        });

        assert_eq!(action.complete().unwrap(), [ip("10.96.0.42")]);
    }

    #[test]
    fn records() {
        let setup = setup(&[FIRST], |_| {});
        let question = Question {
            name: "example.com.".to_owned(),
            rrtype: RecordType::MX,
            rrclass: ClassCode::IN,
        };
        let action = setup.requester.retrieve_records(&question, &[]);

        assert_eq!(setup.names(), [("example.com.".to_owned(), RecordType::MX)]);
        let mx = record(
            "example.com.",
            RData::Mx {
                preference: 10,
                exchange: "mail.example.com.".to_owned(),
            },
        );
        setup.reply(0, |message| message.answers = vec![mx.clone()]);

        assert_eq!(action.complete().unwrap(), [mx]);
    }

    #[test]
    fn records_of_the_question_only() {
        let setup = setup(&[FIRST], |_| {});
        let question = Question {
            name: "example.com.".to_owned(),
            rrtype: RecordType::MX,
            rrclass: ClassCode::IN,
        };
        let action = setup.requester.retrieve_records(&question, &[]);

        let mx = record(
            "example.com.",
            RData::Mx {
                preference: 10,
                exchange: "mail.example.com.".to_owned(),
            },
        );
        let chaos = Record {
            rrclass: ClassCode::CHAOS,
            ..mx.clone()
        };
        setup.reply(0, |message| {
            message.answers = vec![chaos.clone(), mx.clone()]
        });

        assert_eq!(action.complete().unwrap(), [mx]);
    }

    #[test]
    fn addresses_of_the_question_type_only() {
        let setup = setup(&[FIRST], |session| {
            session.lookup_policy = LookupPolicy::UNORDERED
        });
        let action = setup
            .requester
            .retrieve_all_by_name(Some("example.com"), &[]);

        let aaaa = Record {
            name: "example.com.".to_owned(),
            rrtype: RecordType::AAAA,
            rrclass: ClassCode::IN,
            ttl: 300,
            rdata: RData::Aaaa("2001:db8::1".parse().unwrap()),
        };
        // An AAAA record does not answer the A question, so only the address of the A record is used.
        setup.reply(0, |message| {
            message.answers = vec![aaaa.clone(), a("example.com.", "192.0.2.7")]
        });
        setup.reply(1, |_| {});

        assert_eq!(action.complete().unwrap(), [ip("192.0.2.7")]);
    }

    #[test]
    fn records_of_idn() {
        let setup = setup(&[FIRST], |_| {});
        let question = Question {
            name: "bücher.example.".to_owned(),
            rrtype: RecordType::MX,
            rrclass: ClassCode::IN,
        };
        let _action = setup.requester.retrieve_records(&question, &[]);

        assert_eq!(
            setup.names(),
            [("xn--bcher-kva.example.".to_owned(), RecordType::MX)]
        );
    }
}
