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

use bytes::BytesMut;
use libudp::requests::sockactions::SocketAction;
use libudp::utils::concurrent::ScheduledThreadPoolExecutor;
use libudp_dns::entities::{ClassCode, Message, Question, RData, Record, RecordType, ResponseCode};
use libudp_dns::{
    ConnectionListener, DefaultElementProvider, DefaultOriginManagerBuilder, LookupConfig,
    LookupPolicy, OriginManager, OriginOrder, SocketPolicy, Work,
};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

struct Server {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
}

type Handler = dyn Fn(&Message, bool) -> Option<Message> + Send + Sync;

impl Server {
    fn start(
        tcp: bool,
        handler: impl Fn(&Message, bool) -> Option<Message> + Send + Sync + 'static,
    ) -> Self {
        let handler: Arc<Handler> = Arc::new(handler);
        let queries = Arc::new(AtomicUsize::new(0));
        let (udp, listener) = (0..50)
            .find_map(|_| {
                let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
                let port = udp.local_addr().ok()?.port();
                let listener = if tcp {
                    TcpListener::bind(("127.0.0.1", port)).ok()
                } else {
                    None
                };
                (!tcp || listener.is_some()).then_some((udp, listener))
            })
            .unwrap();
        let address = udp.local_addr().unwrap();

        let (handler_udp, queries_udp) = (handler.clone(), queries.clone());
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok((length, client)) = udp.recv_from(&mut buffer) {
                queries_udp.fetch_add(1, Ordering::SeqCst);
                if let Some(response) = handler_udp(&read_query(&buffer[..length]), false) {
                    let mut reply = BytesMut::new();
                    response.encode(&mut reply).unwrap();
                    udp.send_to(&reply, client).unwrap();
                }
            }
        });
        if let Some(listener) = listener {
            let queries_tcp = queries.clone();
            thread::spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    let mut length = [0; 2];
                    stream.read_exact(&mut length).unwrap();
                    let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                    stream.read_exact(&mut query).unwrap();
                    queries_tcp.fetch_add(1, Ordering::SeqCst);
                    if let Some(response) = handler(&read_query(&query), true) {
                        let mut reply = BytesMut::new();
                        response.encode(&mut reply).unwrap();
                        let length = u16::try_from(reply.len()).unwrap();
                        stream.write_all(&length.to_be_bytes()).unwrap();
                        stream.write_all(&reply).unwrap();
                    }
                }
            });
        }
        Self { address, queries }
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

fn read_query(bytes: &[u8]) -> Message {
    let mut bytes = bytes.to_vec();
    bytes[2] |= 0x80;
    Message::decode(&bytes, false).unwrap()
}

fn response(query: &Message) -> Message {
    let mut message = Message::default();
    message
        .set_xid(query.xid())
        .set_response(true)
        .set_questions(query.questions().to_vec());
    message
}

fn record(name: &str, rdata: RData, rrtype: RecordType) -> Record {
    Record::new(name, rrtype, ClassCode::In, 60, rdata)
}

fn a(name: &str, address: Ipv4Addr) -> Record {
    record(name, RData::A(address), RecordType::A)
}

fn answer(
    table: &'static [(&'static str, Ipv4Addr)],
) -> impl Fn(&Message, bool) -> Option<Message> {
    move |query, _| {
        let mut message = response(query);
        let question = &query.questions()[0];
        if question.record_type() == RecordType::A {
            message.set_answers(
                table
                    .iter()
                    .filter(|(name, _)| question.name().eq_ignore_ascii_case(name))
                    .map(|(name, address)| a(name, *address))
                    .collect(),
            );
        }
        Some(message)
    }
}

fn builder(server: &Server) -> DefaultOriginManagerBuilder {
    let config = LookupConfig {
        origins: vec![server.address],
        ..LookupConfig::default()
    };
    DefaultOriginManagerBuilder::new()
        .set_lookup_config(config)
        .set_element_provider(Arc::new(DefaultElementProvider::parse("")))
        .set_lookup_policy(LookupPolicy::of(LookupPolicy::IPV4).unwrap())
        .set_default_timeout(Duration::from_secs(5))
}

fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

const EXAMPLE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

fn question(name: &str, rrtype: RecordType) -> Question {
    Question::new(name, rrtype, ClassCode::In)
}

#[test]
fn retrieves_and_caches() -> io::Result<()> {
    let server = Server::start(false, answer(&[("example.com.", EXAMPLE)]));
    let manager = builder(&server).build()?;

    assert_eq!(
        manager.retrieve_all_by_name("example.com").complete()?,
        [IpAddr::V4(EXAMPLE)]
    );
    assert_eq!(
        manager.retrieve_by_name("example.com").complete()?,
        IpAddr::V4(EXAMPLE)
    );
    assert_eq!(
        manager.retrieve_by_name("EXAMPLE.com.").complete()?,
        IpAddr::V4(EXAMPLE)
    );

    assert_eq!(server.queries(), 1);
    assert_eq!(manager.address_cache().len(), 1);
    manager.shutdown_now();
    Ok(())
}

#[test]
fn additional_records_skip_cache() -> io::Result<()> {
    let server = Server::start(false, answer(&[("example.com.", EXAMPLE)]));
    let manager = builder(&server).build()?;
    let additional_records = [Record::opt(1232, 0, 0, 0, Vec::new())];

    manager
        .retrieve_by_name_with("example.com", &additional_records)
        .complete()?;
    manager
        .retrieve_by_name_with("example.com", &additional_records)
        .complete()?;

    assert_eq!(server.queries(), 2);
    assert!(manager.address_cache().is_empty());
    manager.shutdown_now();
    Ok(())
}

#[test]
fn known_hosts() -> io::Result<()> {
    let server = Server::start(false, answer(&[]));
    let manager = builder(&server)
        .set_element_provider(Arc::new(DefaultElementProvider::parse(
            "10.0.0.5 db.internal\n",
        )))
        .build()?;

    assert_eq!(
        manager.retrieve_by_name("192.0.2.1").complete()?,
        ip("192.0.2.1")
    );
    assert_eq!(manager.retrieve_by_name("").complete()?, ip("127.0.0.1"));
    assert_eq!(
        manager.retrieve_by_name("localhost").complete()?,
        ip("127.0.0.1")
    );
    assert_eq!(
        manager.retrieve_by_name("db.internal").complete()?,
        ip("10.0.0.5")
    );
    assert_eq!(server.queries(), 0);
    manager.shutdown_now();
    Ok(())
}

#[test]
fn missing_host() {
    let server = Server::start(false, |query, _| {
        let mut message = response(query);
        message
            .set_rcode(ResponseCode::Nxdomain)
            .set_authoritative(true);
        message.set_authority(vec![record(
            "example.com.",
            RData::Soa {
                mname: "ns.example.com.".to_owned(),
                rname: "root.example.com.".to_owned(),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                min: 30,
            },
            RecordType::Soa,
        )]);
        Some(message)
    });
    let manager = builder(&server)
        .set_error_cache_expiry(Duration::from_secs(60))
        .build()
        .unwrap();

    let error = manager
        .retrieve_by_name("missing.example.com")
        .complete()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);

    let cached = manager
        .retrieve_by_name("missing.example.com")
        .complete()
        .unwrap_err();
    assert_eq!(cached.kind(), io::ErrorKind::NotFound);
    assert_eq!(server.queries(), 1);
    manager.shutdown_now();
}

#[test]
fn silent_server() {
    let server = Server::start(false, |_, _| None);
    let manager = builder(&server)
        .set_default_timeout(Duration::from_millis(300))
        .build()
        .unwrap();

    let error = manager
        .retrieve_by_name("example.com")
        .complete()
        .unwrap_err();

    assert_ne!(error.kind(), io::ErrorKind::InvalidInput);
    // The failure is kept for a short time, RFC 9520.
    assert_eq!(manager.address_cache().len(), 1);
    assert_eq!(server.queries(), 2, "the server is asked twice by default");
    manager.shutdown_now();
}

#[test]
fn records() {
    let mx = record(
        "example.com.",
        RData::Mx {
            preference: 10,
            exchange: "mail.example.com.".to_owned(),
        },
        RecordType::Mx,
    );
    let answer = mx.clone();
    let server = Server::start(false, move |query, _| {
        let mut message = response(query);
        message.set_answers(vec![answer.clone()]);
        Some(message)
    });
    let manager = builder(&server).build().unwrap();

    let records = manager
        .retrieve_records(&question("example.com", RecordType::Mx))
        .complete()
        .unwrap();

    assert_eq!(records, [mx]);
    manager.shutdown_now();
}

#[test]
fn plain_query() -> io::Result<()> {
    let server = Server::start(false, answer(&[("example.com.", EXAMPLE)]));
    let manager = builder(&server).build()?;

    let received = manager
        .request_default(&question("example.com.", RecordType::A))
        .complete()?;
    let from_server = manager
        .request(server.address, &question("example.com.", RecordType::A))
        .complete()?;

    assert_eq!(received.message().answers().len(), 1);
    assert_eq!(from_server.message().answers().len(), 1);
    assert_eq!(
        received.remote_address().map(|address| address.port()),
        Some(server.address.port())
    );
    assert_eq!(manager.origins()[0].socket_addr(), Some(server.address));
    manager.shutdown_now();
    Ok(())
}

#[test]
fn proxy() {
    let silent = Server::start(false, |_, _| None);
    let server = Server::start(false, answer(&[("example.com.", EXAMPLE)]));
    let manager = builder(&silent)
        .set_proxy(vec![server.address])
        .build()
        .unwrap();

    manager
        .request_default(&question("example.com.", RecordType::A))
        .complete()
        .unwrap();

    assert_eq!(silent.queries(), 0);
    assert_eq!(server.queries(), 1);
    manager.shutdown_now();
}

#[test]
fn safe_only() -> io::Result<()> {
    static TABLE: [(&str, Ipv4Addr); 2] = [
        ("public.example.", Ipv4Addr::new(8, 8, 8, 8)),
        ("private.example.", Ipv4Addr::new(10, 0, 0, 1)),
    ];
    let server = Server::start(false, answer(&TABLE));
    let manager = builder(&server).build()?;

    assert_eq!(
        manager.retrieve_safe_by_name("public.example").complete()?,
        Some(ip("8.8.8.8"))
    );
    assert_eq!(
        manager
            .retrieve_safe_by_name("private.example")
            .complete()?,
        None
    );
    assert_eq!(
        manager
            .retrieve_safe_by_name("unknown.example")
            .complete()?,
        None
    );
    manager.shutdown_now();
    Ok(())
}

#[test]
fn tcp_after_truncation() {
    let server = Server::start(true, |query, tcp| {
        let mut message = response(query);
        if tcp {
            message.set_answers(vec![a("example.com.", EXAMPLE)]);
        } else {
            message.set_truncated(true);
        }
        Some(message)
    });
    let manager = builder(&server).build().unwrap();

    assert_eq!(
        manager.retrieve_by_name("example.com").complete().unwrap(),
        IpAddr::V4(EXAMPLE)
    );
    assert_eq!(server.queries(), 2);
    manager.shutdown_now();
}

#[test]
fn tcp_off() {
    let server = Server::start(true, |query, _| {
        let mut message = response(query);
        message.set_truncated(true);
        Some(message)
    });
    let manager = builder(&server)
        .set_tcp_enabled(false)
        .set_attempts(1)
        .build()
        .unwrap();

    assert!(manager.retrieve_by_name("example.com").complete().is_err());
    assert_eq!(server.queries(), 1);
    manager.shutdown_now();
}

#[test]
fn merging() {
    let server = Server::start(false, |query, _| {
        thread::sleep(Duration::from_millis(300));
        let mut message = response(query);
        message.set_answers(vec![a("example.com.", EXAMPLE)]);
        Some(message)
    });
    let manager = Arc::new(builder(&server).set_merge_limit(8).build().unwrap());

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let manager = manager.clone();
            thread::spawn(move || {
                manager
                    .request_default(&question("example.com.", RecordType::A))
                    .complete()
                    .unwrap()
            })
        })
        .collect();
    for handle in handles {
        assert_eq!(handle.join().unwrap().message().answers().len(), 1);
    }

    assert!(
        server.queries() < 4,
        "{} queries were sent",
        server.queries()
    );
    manager.shutdown_now();
}

struct Recorder(Mutex<Vec<String>>);

impl ConnectionListener for Recorder {
    fn on_request(&self, _: &mut dyn Work, address: SocketAddr, result: Result<(), &io::Error>) {
        let state = if result.is_ok() { "written" } else { "failed" };
        self.0.lock().unwrap().push(format!("{address} {state}"));
    }

    fn on_success(&self, _: &mut dyn Work) {
        self.0.lock().unwrap().push("success".to_owned());
    }
}

#[test]
fn tells_listeners() {
    let server = Server::start(false, answer(&[("example.com.", EXAMPLE)]));
    let log = Arc::new(Recorder(Mutex::new(Vec::new())));
    let manager = builder(&server)
        .add_connection_listener(Arc::clone(&log) as Arc<dyn ConnectionListener>)
        .build()
        .unwrap();

    manager
        .retrieve_all_by_name("example.com")
        .complete()
        .unwrap();
    manager
        .retrieve_all_by_name("example.com")
        .complete()
        .unwrap();

    assert_eq!(
        *log.0.lock().unwrap(),
        [format!("{} written", server.address), "success".to_owned()]
    );
    manager.shutdown_now();
}

#[test]
fn own_socket() {
    let server = Server::start(
        false,
        answer(&[("example.com.", EXAMPLE), ("example.net.", EXAMPLE)]),
    );
    let manager = builder(&server)
        .set_socket_policy(SocketPolicy::None)
        .build()
        .unwrap();

    assert_eq!(manager.socket_policy(), SocketPolicy::None);
    for host in ["example.com", "example.net", "example.com"] {
        assert_eq!(
            manager.retrieve_all_by_name(host).complete().unwrap(),
            [IpAddr::V4(EXAMPLE)]
        );
    }
    assert_eq!(server.queries(), 2);
    manager.shutdown_now();
}

#[test]
fn event_pool() {
    let server = Server::start(false, answer(&[("example.com.", EXAMPLE)]));
    let pool = ScheduledThreadPoolExecutor::new(2, 64).unwrap();
    let manager = builder(&server)
        .set_event_pool(pool.clone())
        .build()
        .unwrap();

    assert_eq!(manager.event_pool().shard_count(), 2);
    assert_eq!(
        manager
            .retrieve_all_by_name("example.com")
            .complete()
            .unwrap(),
        [IpAddr::V4(EXAMPLE)]
    );
    manager.shutdown_now();

    let (sender, done) = std::sync::mpsc::channel();
    pool.provide()
        .execute(move || sender.send(()).unwrap())
        .unwrap();
    assert!(done.recv_timeout(Duration::from_secs(5)).is_ok());
}

#[test]
fn builder_settings() {
    let server = Server::start(false, answer(&[]));
    let manager = builder(&server)
        .set_default_timeout(Duration::from_secs(3))
        .set_search(vec![
            "a.example".to_owned(),
            "b.example".to_owned(),
            "a.example".to_owned(),
        ])
        .set_ndots(3)
        .set_max_query_count(4)
        .set_max_buffer_size(1232)
        .set_extension_enabled(false)
        .set_casing_checks_enabled(true)
        .set_early_enabled(true)
        .set_deep_lookup_enabled(false)
        .set_request_timeout_retry(true)
        .set_merge_limit(5)
        .build()
        .unwrap();

    assert_eq!(manager.default_timeout(), Some(Duration::from_secs(3)));
    assert_eq!(manager.search(), ["a.example", "b.example"]);
    assert_eq!(manager.ndots(), 3);
    assert_eq!(manager.max_query_count(), Some(4));
    assert_eq!(manager.max_buffer_size(), 1232);
    assert!(!manager.is_extension_enabled());
    assert!(manager.is_casing_checks_enabled());
    assert!(manager.is_early_enabled());
    assert!(!manager.is_deep_lookup_enabled());
    assert!(manager.is_retry_on_timeout());
    assert_eq!(manager.merge_limit(), 5);
    assert_eq!(
        manager.lookup_policy(),
        LookupPolicy::of(LookupPolicy::IPV4).unwrap()
    );
    manager.shutdown_now();
}

#[test]
fn config_defaults() {
    let server = Server::start(false, answer(&[]));
    let config = LookupConfig {
        origins: vec![server.address],
        search: vec!["lan".to_owned()],
        ndots: 2,
        timeout: Duration::from_secs(7),
        ..LookupConfig::default()
    };
    let manager = DefaultOriginManagerBuilder::new()
        .set_lookup_config(config)
        .build()
        .unwrap();

    assert_eq!(manager.default_timeout(), Some(Duration::from_secs(7)));
    assert_eq!(manager.search(), ["lan"]);
    assert_eq!(manager.ndots(), 2);
    assert_eq!(manager.max_query_count(), Some(16));
    assert_eq!(manager.max_buffer_size(), 1232);
    assert!(manager.is_extension_enabled());
    assert!(!manager.is_casing_checks_enabled());
    assert_eq!(manager.origins()[0].socket_addr(), Some(server.address));
    manager.shutdown_now();
}

#[test]
fn shuffles_system_origins() {
    let origins: Vec<SocketAddr> = (1..=20u8)
        .map(|last| SocketAddr::from(([192, 0, 2, last], 53)))
        .collect();
    let manager = DefaultOriginManagerBuilder::new()
        .set_lookup_config(LookupConfig {
            origins: origins.clone(),
            ..LookupConfig::default()
        })
        .set_origin_order(OriginOrder::Shuffled)
        .build()
        .unwrap();
    let ordered = || -> Vec<Option<SocketAddr>> {
        manager
            .origins()
            .iter()
            .map(|origin| origin.socket_addr())
            .collect()
    };
    let expected: Vec<Option<SocketAddr>> = origins.iter().copied().map(Some).collect();
    assert!((0..20).any(|_| ordered() != expected));
    let mut sorted = ordered();
    sorted.sort();
    assert_eq!(sorted, expected);
    manager.shutdown_now();
}

#[test]
fn zero_timeout() {
    let server = Server::start(false, answer(&[]));
    let manager = builder(&server)
        .set_default_timeout(Duration::ZERO)
        .build()
        .unwrap();
    assert_eq!(manager.default_timeout(), None);
    manager.shutdown_now();
}

#[test]
fn bad_settings() {
    let server = Server::start(false, answer(&[]));

    for size in [0, 511] {
        let small = builder(&server).set_max_buffer_size(size).build();
        assert_eq!(
            small.err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    let sockets = builder(&server).set_socket_count(0).build();
    assert_eq!(
        sockets.err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );

    let range = builder(&server)
        .set_required_range(Duration::from_secs(10), Duration::from_secs(1))
        .build();
    assert_eq!(
        range.err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );

    for attempts in [0, 6] {
        let attempts = builder(&server).set_attempts(attempts).build();
        assert_eq!(
            attempts.err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
}

#[test]
fn closing() {
    let server = Server::start(false, answer(&[("example.com.", EXAMPLE)]));
    let manager: OriginManager = builder(&server).build().unwrap();
    manager.retrieve_by_name("example.com").complete().unwrap();
    assert!(!manager.address_cache().is_empty());

    manager.shutdown_now();

    assert!(manager.address_cache().is_empty());
}
