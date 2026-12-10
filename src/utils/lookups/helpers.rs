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
use crate::entities::message::Message;
use crate::entities::record::RData;
use crate::errors::unknown_host_error::UnknownHostError;
use crate::utils::cache::global_cache_view::GlobalCacheView;
use crate::utils::name::{self, is_subdomain, qualified};
use std::collections::HashMap;
use std::io;
use std::time::Duration;

pub(crate) fn resolve(cname_cache: &GlobalCacheView, name: &str) -> io::Result<String> {
    let first = match cname_cache.element_by_name(name) {
        Some(first) => first,
        // Nothing in the cache at all
        None => return Ok(name.to_owned()),
    };
    let second = cname_cache.element_by_name(&first);
    if second.is_none() {
        return Ok(first);
    }
    let second = second.unwrap();

    check_unique(name, &first, &second)?;
    walk(cname_cache, name, first, second)
}

fn walk(
    cname_cache: &GlobalCacheView,
    name: &str,
    mut first: String,
    second: String,
) -> io::Result<String> {
    let mut pending = false;
    let mut value = second;
    while let Some(second) = cname_cache.element_by_name(&value) {
        check_unique(name, &first, &second)?;
        value = second;
        if pending {
            first = cname_cache.element_by_name(&first).unwrap_or(first);
        }
        pending = !pending;
    }
    Ok(value)
}

fn check_unique(name: &str, first: &str, second: &str) -> io::Result<()> {
    if name::normalize(first) == name::normalize(second) {
        let message = format!("Cannot resolve a CNAME with itself! Name: {name}");
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            UnknownHostError::new(message),
        ));
    }
    Ok(())
}

pub(crate) fn negative(name: &str, response: &Message) -> Option<Duration> {
    response
        .authority
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Soa { min, .. } if is_subdomain(name, &record.name) => {
                Some(Duration::from_secs(u64::from(record.ttl.min(*min))))
            }
            _ => None,
        })
        .min()
}

pub(crate) fn leads_to(from: &str, to: &str, names: &HashMap<String, String>) -> bool {
    let mut value = from;
    // A chain without a cycle visits every name at most once, so more steps than names means a cycle.
    for _ in 0..=names.len() {
        let next = match names.get(value) {
            Some(next) => next,
            None => return false,
        };
        if next == to {
            return true;
        }
        value = next;
    }
    false
}

pub(crate) fn cnames(
    name: &str,
    response: &Message,
    cname_cache: &GlobalCacheView,
) -> io::Result<HashMap<String, String>> {
    let suffix = qualified(name);
    let redirect = redirect(&suffix, response, cname_cache)?;
    let mut names = HashMap::new();
    if let Some(redirect) = &redirect {
        names.insert(suffix.clone(), redirect.clone());
    }

    let mut ttls = HashMap::new();
    let rrclass = response.questions.first().map(|question| question.rrclass);
    for record in &response.answers {
        let RData::Cname(target) = &record.rdata else {
            continue;
        };
        // An alias of another class says nothing about the name of the question.
        if rrclass.is_some_and(|rrclass| rrclass != ClassCode::ANY && rrclass != record.rrclass) {
            continue;
        }
        let from = qualified(&record.name);
        let to = qualified(target);
        if from == to || (redirect.is_some() && from == suffix) {
            continue;
        }
        ttls.insert(from.clone(), record.ttl);
        names.insert(from, to);
    }

    // Only the aliases on the chain of the question are cached, the others are not part of the answer.
    let mut value = &suffix;
    for _ in 0..names.len() {
        let Some(next) = names.get(value) else {
            break;
        };
        if let Some(&ttl) = ttls.get(value).filter(|_| is_subdomain(value, &suffix)) {
            let authoritative = response.authoritative && *value == suffix;
            cname_cache.cache(
                value,
                next,
                authoritative,
                Duration::from_secs(u64::from(ttl)),
            );
        }
        value = next;
    }
    Ok(names)
}

/// The names that are tried in turn for the provided name, see `search` and `ndots` in resolv.conf(5).
pub(crate) fn candidates(name: &str, search: &[String], ndots: u32) -> Vec<String> {
    if search.is_empty() || name.ends_with('.') {
        return vec![name.to_owned()];
    }
    let mut candidates: Vec<String> = search
        .iter()
        .map(|scope| format!("{name}.{scope}"))
        .collect();
    if name.matches('.').count() < ndots as usize {
        candidates.push(name.to_owned());
    } else {
        candidates.insert(0, name.to_owned());
    }
    candidates
}

/// The last name of the chain of aliases from the provided name.
pub(crate) fn chain_end(name: &str, names: &HashMap<String, String>) -> String {
    let mut value = qualified(name);
    for _ in 0..names.len() {
        match names.get(&value) {
            Some(next) => value = next.clone(),
            None => break,
        }
    }
    value
}

/// The smallest TTL of the aliases on the chain from the provided name, the records behind them may not be kept
/// longer than the aliases.
pub(crate) fn alias_ttl(name: &str, response: &Message, names: &HashMap<String, String>) -> u32 {
    let from = qualified(name);
    response
        .answers
        .iter()
        .filter(|record| match &record.rdata {
            RData::Cname(_) => {
                let owner = qualified(&record.name);
                names.contains_key(&owner) && (owner == from || leads_to(&from, &owner, names))
            }
            RData::Dname(_) => names.contains_key(&from) && is_subdomain(&from, &record.name),
            _ => false,
        })
        .map(|record| record.ttl)
        .min()
        .unwrap_or(u32::MAX)
}

fn redirect(
    name: &str,
    response: &Message,
    cname_cache: &GlobalCacheView,
) -> io::Result<Option<String>> {
    for record in &response.answers {
        let RData::Dname(target) = &record.rdata else {
            continue;
        };
        let domain = qualified(&record.name);
        if domain == "." || name == domain || !is_subdomain(name, &domain) {
            continue;
        }

        let prefix = &name[..name.len() - domain.len()];
        let value = if target == "." {
            prefix.to_owned()
        } else {
            format!("{prefix}{}", target.to_ascii_lowercase())
        };
        if value.len() >= 255 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                UnknownHostError::new(value),
            ));
        }
        cname_cache.cache(
            name,
            &value,
            false,
            Duration::from_secs(u64::from(record.ttl)),
        );
        return Ok(Some(value));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::class_code::ClassCode;
    use crate::entities::record::Record;
    use crate::entities::record_type::RecordType;
    use crate::errors::unknown_host_error::has_cause;

    const SECOND: Duration = Duration::from_secs(1);

    fn cache() -> GlobalCacheView {
        GlobalCacheView::new(Duration::ZERO, Duration::from_secs(1000)).unwrap()
    }

    fn record(name: &str, rrtype: RecordType, ttl: u32, rdata: RData) -> Record {
        Record {
            name: name.to_owned(),
            rrtype,
            rrclass: ClassCode::IN,
            ttl,
            rdata,
        }
    }

    fn soa(name: &str, ttl: u32, min: u32) -> Record {
        let rdata = RData::Soa {
            mname: "ns.example.com.".into(),
            rname: "hostmaster.example.com.".into(),
            serial: 1,
            refresh: 7200,
            retry: 3600,
            expire: 1_209_600,
            min,
        };
        record(name, RecordType::SOA, ttl, rdata)
    }

    fn cname(name: &str, target: &str) -> Record {
        record(name, RecordType::CNAME, 60, RData::Cname(target.into()))
    }

    fn dname(name: &str, target: &str) -> Record {
        record(name, RecordType::DNAME, 60, RData::Dname(target.into()))
    }

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|&(from, to)| (from.to_owned(), to.to_owned()))
            .collect()
    }

    mod negative_ttl {
        use super::*;

        #[test]
        fn compressed_response() {
            let mut bytes = vec![0x12, 0x34, 0x84, 0x03, 0, 1, 0, 0, 0, 1, 0, 0];
            bytes.extend(b"\x07example\x03com\x00");
            bytes.extend([0, 1, 0, 1]);
            bytes.extend([0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 30, 0, 38]);
            bytes.extend(b"\x02ns");
            bytes.extend([0xc0, 0x0c]);
            bytes.extend(b"\x0ahostmaster");
            bytes.extend([0xc0, 0x0c]);
            for value in [1u32, 7200, 3600, 1_209_600, 5] {
                bytes.extend(value.to_be_bytes());
            }

            let response = Message::decode(&bytes, false).unwrap();
            assert_eq!(negative("www.example.com.", &response), Some(5 * SECOND));
        }

        #[test]
        fn negative_ttl_is_smallest() {
            let response = |records| Message {
                authority: records,
                ..Message::default()
            };

            let both = response(vec![
                soa("example.com.", 30, 5),
                soa("com.", 10, 100),
                soa(".", 50, 50),
            ]);
            assert_eq!(negative("www.example.com.", &both), Some(5 * SECOND));
            assert_eq!(negative("www.example.org.", &both), Some(50 * SECOND));
            assert_eq!(
                negative("example.org", &response(vec![soa("example.com.", 30, 5)])),
                None
            );
            assert_eq!(
                negative("a.example.com", &response(vec![soa("example.com.", 3, 50)])),
                Some(3 * SECOND)
            );
            assert_eq!(negative("example.com", &Message::default()), None);
        }
    }

    mod aliases {
        use super::*;

        #[test]
        fn resolves_chains_of_aliases() {
            let cache = cache();
            assert_eq!(resolve(&cache, "a.example.com.").unwrap(), "a.example.com.");

            cache.cache("a.example.com.", "b.example.com.", false, 10 * SECOND);
            assert_eq!(resolve(&cache, "a.example.com.").unwrap(), "b.example.com.");

            cache.cache("b.example.com.", "c.example.com.", false, 10 * SECOND);
            cache.cache("c.example.com.", "d.example.com.", false, 10 * SECOND);
            cache.cache("d.example.com.", "e.example.com.", false, 10 * SECOND);
            assert_eq!(resolve(&cache, "A.example.com").unwrap(), "e.example.com.");
        }

        #[test]
        fn rejects_loops_of_aliases() {
            for chain in [
                &["a."][..],
                &["a.", "b."],
                &["a.", "b.", "c."],
                &["a.", "b.", "c.", "d.", "e."],
            ] {
                let cache = cache();
                for (name, target) in chain.iter().zip(chain.iter().cycle().skip(1)) {
                    cache.cache(name, target, false, 10 * SECOND);
                }
                let error = resolve(&cache, "a.").unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::NotFound, "{chain:?}");
                assert!(!has_cause(&error));
            }
        }

        #[test]
        fn leads_to_target() {
            let names = map(&[("a.", "b."), ("b.", "c."), ("x.", "x.")]);
            let cases = [
                ("a.", "b.", true),
                ("a.", "c.", true),
                ("b.", "a.", false),
                ("a.", "d.", false),
                ("x.", "y.", false),
                ("unknown.", "a.", false),
            ];
            for (from, to, expected) in cases {
                assert_eq!(expected, leads_to(from, to, &names), "{from} {to}");
            }
        }

        #[test]
        fn maps_response_aliases() {
            let (cache, ttl) = (cache(), 60);
            let response = Message {
                authoritative: true,
                answers: vec![
                    cname("www.example.com.", "cdn.example.net."),
                    cname("cdn.example.net.", "edge.example.net."),
                    cname("self.example.com.", "SELF.example.com."),
                    record(
                        "edge.example.net.",
                        RecordType::A,
                        ttl,
                        RData::A("192.0.2.1".parse().unwrap()),
                    ),
                ],
                ..Message::default()
            };

            let names = cnames("WWW.example.com", &response, &cache).unwrap();
            assert_eq!(
                names,
                map(&[
                    ("www.example.com.", "cdn.example.net."),
                    ("cdn.example.net.", "edge.example.net.")
                ])
            );

            assert_eq!(
                cache.element_by_name("www.example.com.").as_deref(),
                Some("cdn.example.net.")
            );
            assert_eq!(cache.element_by_name("cdn.example.net."), None);
        }

        #[test]
        fn alias_authoritative_only_if_response_is() {
            let answers = vec![cname("a.example.com.", "b.example.com.")];
            for authoritative in [true, false] {
                let cache = cache();
                cnames(
                    "a.example.com.",
                    &Message {
                        authoritative,
                        answers: answers.clone(),
                        ..Message::default()
                    },
                    &cache,
                )
                .unwrap();
                cache.cache("a.example.com.", "other.example.com.", false, 10 * SECOND);
                let expected = if authoritative {
                    "b.example.com."
                } else {
                    "other.example.com."
                };
                assert_eq!(
                    cache.element_by_name("a.example.com.").as_deref(),
                    Some(expected)
                );
            }
        }
    }

    mod dname {
        use super::*;

        #[test]
        fn redirects() {
            let cache = cache();
            let response = Message {
                answers: vec![
                    dname("example.com.", "example.net."),
                    cname("www.example.com.", "www.example.net."),
                ],
                ..Message::default()
            };

            let names = cnames("www.example.com.", &response, &cache).unwrap();
            assert_eq!(names, map(&[("www.example.com.", "www.example.net.")]));
            assert_eq!(
                cache.element_by_name("www.example.com.").as_deref(),
                Some("www.example.net.")
            );

            let aliases = map(&[("www.example.com.", "www.example.net.")]);
            assert_eq!(cnames("example.com.", &response, &cache).unwrap(), aliases);
            assert_eq!(cnames("example.org.", &response, &cache).unwrap(), aliases);
            assert_eq!(cache.element_by_name("example.org."), None);
        }

        #[test]
        fn name_too_long() {
            let target = format!(
                "{}.{}.{}.example.net.",
                "x".repeat(63),
                "y".repeat(63),
                "z".repeat(63)
            );
            let response = Message {
                answers: vec![dname("example.com.", &target)],
                ..Message::default()
            };
            let name = format!("{}.example.com.", "w".repeat(60));
            let error = cnames(&name, &response, &cache()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
    }

    mod chains {
        use super::*;

        #[test]
        fn caches_the_chain_only() {
            let cache = cache();
            let response = Message {
                answers: vec![
                    cname("www.example.com.", "web.www.example.com."),
                    cname("web.www.example.com.", "cdn.example.net."),
                    cname("other.www.example.com.", "evil.example.net."),
                ],
                ..Message::default()
            };
            cnames("www.example.com.", &response, &cache).unwrap();

            assert!(cache.element_by_name("web.www.example.com.").is_some());
            assert_eq!(cache.element_by_name("other.www.example.com."), None);
        }

        #[test]
        fn end_and_ttl() {
            let mut response = Message {
                answers: vec![
                    cname("www.example.com.", "web.example.com."),
                    cname("web.example.com.", "cdn.example.net."),
                    cname("other.example.com.", "evil.example.net."),
                ],
                ..Message::default()
            };
            response.answers[1].ttl = 5;
            response.answers[2].ttl = 1;
            let names = cnames("www.example.com", &response, &cache()).unwrap();

            assert_eq!(chain_end("WWW.example.com", &names), "cdn.example.net.");
            assert_eq!(chain_end("example.org", &names), "example.org.");
            assert_eq!(alias_ttl("www.example.com", &response, &names), 5);
            assert_eq!(alias_ttl("example.org", &response, &names), u32::MAX);
        }

        #[test]
        fn search_candidates() {
            let search = ["a.example".to_owned(), "b.example".to_owned()];
            assert_eq!(
                candidates("db", &search, 1),
                ["db.a.example", "db.b.example", "db"]
            );
            assert_eq!(
                candidates("db.x", &search, 1),
                ["db.x", "db.x.a.example", "db.x.b.example"]
            );
            // With 0 the name is asked first, the search domains still follow.
            assert_eq!(
                candidates("db", &search, 0),
                ["db", "db.a.example", "db.b.example"]
            );
            assert_eq!(candidates("db.", &search, 1), ["db."]);
            assert_eq!(candidates("db", &[], 1), ["db"]);
        }
    }
}
