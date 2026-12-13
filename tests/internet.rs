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

use libudp::requests::sockactions::SocketAction;
use libudp_dns::entities::{ClassCode, Question, RData, RecordType};
use libudp_dns::{
    DefaultElementProvider, DefaultOriginManagerBuilder, LookupConfig, LookupPolicy, OriginManager,
};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

const GOOGLE: &str = "8.8.8.8:53";
const CLOUDFLARE: &str = "1.1.1.1:53";
const ROOT: &str = "198.41.0.4:53";

fn sibling(origin: &str) -> Option<&'static str> {
    match origin {
        GOOGLE => Some("8.8.4.4:53"),
        CLOUDFLARE => Some("1.0.0.1:53"),
        _ => None,
    }
}

fn builder(origin: &str) -> DefaultOriginManagerBuilder {
    let config = LookupConfig {
        origins: std::iter::once(origin)
            .chain(sibling(origin))
            .map(|origin| origin.parse::<SocketAddr>().unwrap())
            .collect(),
        ..LookupConfig::default()
    };
    DefaultOriginManagerBuilder::new()
        .set_lookup_config(config)
        .set_element_provider(std::sync::Arc::new(DefaultElementProvider::parse("")))
        .set_lookup_policy(LookupPolicy::of(LookupPolicy::IPV4).unwrap())
        .set_default_timeout(Duration::from_secs(3))
}

fn question(name: &str, rrtype: RecordType) -> Question {
    Question {
        name: name.to_owned(),
        rrtype,
        rrclass: ClassCode::In,
    }
}

fn finish(manager: OriginManager) {
    manager.shutdown_now();
}

#[test]
#[ignore = "needs the internet"]
fn recursive_resolvers() {
    for origin in [GOOGLE, CLOUDFLARE] {
        let manager = builder(origin).build().unwrap();
        let addresses = manager
            .retrieve_all_by_name("example.com")
            .complete()
            .unwrap();
        println!("{origin}: example.com = {addresses:?}");
        assert!(!addresses.is_empty());
        assert!(addresses.iter().all(|address| address.is_ipv4()));
        assert_eq!(
            manager
                .retrieve_all_by_name("example.com")
                .complete()
                .unwrap(),
            addresses
        );
        finish(manager);
    }
}

#[test]
#[ignore = "needs the internet"]
fn finds_ipv4_and_ipv6_addresses() {
    let manager = builder(GOOGLE)
        .set_lookup_policy(
            LookupPolicy::of(LookupPolicy::IPV4 | LookupPolicy::IPV6 | LookupPolicy::IPV4_FIRST)
                .unwrap(),
        )
        .build()
        .unwrap();
    let addresses = manager
        .retrieve_all_by_name("google.com")
        .complete()
        .unwrap();
    println!("google.com = {addresses:?}");
    assert!(addresses.iter().any(|address| address.is_ipv4()));
    assert!(addresses.iter().any(|address| address.is_ipv6()));
    assert!(addresses[0].is_ipv4(), "IPv4 comes first");
    finish(manager);
}

#[test]
#[ignore = "needs the internet"]
fn nonexistent_host() {
    let manager = builder(GOOGLE).build().unwrap();
    let error = manager
        .retrieve_all_by_name("this-host-does-not-exist-libdns.example.com")
        .complete()
        .unwrap_err();
    println!("{error}");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let again = manager
        .retrieve_all_by_name("this-host-does-not-exist-libdns.example.com")
        .complete()
        .unwrap_err();
    assert_eq!(again.kind(), io::ErrorKind::NotFound);
    finish(manager);
}

#[test]
#[ignore = "needs the internet"]
fn follows_cname() {
    let manager = builder(CLOUDFLARE).build().unwrap();
    let addresses = manager
        .retrieve_all_by_name("www.github.com")
        .complete()
        .unwrap();
    println!("www.github.com = {addresses:?}");
    assert!(!addresses.is_empty());
    finish(manager);
}

#[test]
#[ignore = "needs the internet"]
fn mail_servers() {
    let manager = builder(GOOGLE).build().unwrap();
    let records = manager
        .retrieve_records(&question("gmail.com.", RecordType::Mx))
        .complete()
        .unwrap();
    println!("gmail.com MX = {records:?}");
    assert!(
        records
            .iter()
            .any(|record| matches!(&record.rdata, RData::Mx { exchange, .. } if exchange.ends_with("google.com.")))
    );
    finish(manager);
}

#[test]
#[ignore = "needs the internet"]
fn tcp_fallback() {
    let manager = builder(GOOGLE)
        .set_extension_enabled(false)
        .set_tcp_enabled(true)
        .build()
        .unwrap();
    let records = manager
        .retrieve_records(&question("google.com.", RecordType::Txt))
        .complete()
        .unwrap();
    println!("google.com TXT = {} records", records.len());
    assert!(records.len() > 3);
    finish(manager);
}

#[test]
#[ignore = "needs the internet"]
fn casing_without_shared_socket() {
    let manager = builder(GOOGLE)
        .set_casing_checks_enabled(true)
        .set_socket_policy(libudp_dns::SocketPolicy::None)
        .build()
        .unwrap();
    for host in ["example.com", "example.org", "example.net"] {
        let addresses = manager.retrieve_all_by_name(host).complete().unwrap();
        println!("{host} = {addresses:?}");
        assert!(!addresses.is_empty());
    }
    finish(manager);
}

#[test]
#[ignore = "needs the internet"]
fn from_root_servers() {
    let manager = builder(ROOT)
        .set_deep_lookup_enabled(false)
        .set_max_query_count(64)
        .set_default_timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let addresses = manager
        .retrieve_all_by_name("example.com")
        .complete()
        .unwrap();
    println!("example.com from the roots = {addresses:?}");
    assert!(!addresses.is_empty());
    let zone = manager.origin_cache().elements_by_name("example.com.");
    println!("servers of example.com = {zone:?}");
    assert!(!zone.is_empty());
    finish(manager);
}

#[test]
#[ignore = "needs the internet"]
fn system_resolvers() {
    let manager = DefaultOriginManagerBuilder::new().build().unwrap();
    println!("origins of the system: {:?}", manager.origins());
    let addresses = manager
        .retrieve_all_by_name("example.com")
        .complete()
        .unwrap();
    println!("example.com = {addresses:?}");
    assert!(!addresses.is_empty());
    finish(manager);
}
