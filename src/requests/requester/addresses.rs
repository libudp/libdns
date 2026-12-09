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

use super::Requester;
use crate::entities::class_code::ClassCode;
use crate::entities::message::Question;
use crate::entities::record::{RData, Record};
use crate::entities::record_type::RecordType;
use crate::errors::unknown_host_error::UnknownHostError;
use crate::requests::lookup_action::{AddressLookupAction, LookupAction, RecordLookupAction};
use crate::utils::address::is_localhost;
use crate::utils::buffer::check;
use crate::utils::cache::address_cache_view::CacheNode;
use crate::utils::lookups::helpers::candidates;
use crate::utils::lookups::lookup::{address_lookup, record_lookup};
use crate::utils::lookups::lookup_policy::LookupPolicy;
use libudp::utils::concurrent::CompletableFuture;
use std::borrow::Cow;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

// Use a fairly large TTL (1 day, i.e. 86400 seconds).
const ELEMENT_TTL: u32 = 24 * 60 * 60;

enum Known {
    Addresses(Vec<IpAddr>),
    Ask(String),
}

impl Requester {
    pub(crate) fn retrieve_by_name(
        self: &Arc<Self>,
        inet_host: Option<&str>,
        additional_records: &[Record],
    ) -> LookupAction<IpAddr> {
        let all = self.addresses(inet_host, additional_records);
        let first = CompletableFuture::new();
        let (addresses, result) = (all.clone(), first.clone());
        all.when_complete(move |_| match addresses.get() {
            Ok(addresses) => match addresses.first() {
                Some(&address) => {
                    result.complete(address);
                }
                None => {
                    result.complete_exceptionally(io::ErrorKind::NotFound.into());
                }
            },
            Err(error) => {
                result.complete_exceptionally(error);
            }
        });
        LookupAction::new(first)
    }

    pub(crate) fn retrieve_all_by_name(
        self: &Arc<Self>,
        inet_host: Option<&str>,
        additional_records: &[Record],
    ) -> AddressLookupAction {
        LookupAction::new(self.addresses(inet_host, additional_records))
    }

    fn addresses(
        self: &Arc<Self>,
        inet_host: Option<&str>,
        additional_records: &[Record],
    ) -> CompletableFuture<Vec<IpAddr>> {
        match self.lookup_addresses(inet_host, additional_records) {
            Ok(Known::Addresses(addresses)) => CompletableFuture::completed_future(addresses),
            Ok(Known::Ask(hostname)) => self.ask_addresses(&hostname, additional_records),
            Err(error) => CompletableFuture::failed_future(error),
        }
    }

    fn ask_addresses(
        self: &Arc<Self>,
        hostname: &str,
        additional_records: &[Record],
    ) -> CompletableFuture<Vec<IpAddr>> {
        let promise = CompletableFuture::new();
        match self.client.channel() {
            Ok(channel) => {
                self.release_when_done(&promise, &channel);
                address_lookup(
                    self,
                    channel,
                    hostname,
                    additional_records.to_vec(),
                    promise.clone(),
                );
            }
            Err(error) => {
                promise.complete_exceptionally(error);
            }
        }
        promise
    }

    pub(crate) fn retrieve_records(
        self: &Arc<Self>,
        question: &Question,
        additional_records: &[Record],
    ) -> RecordLookupAction {
        // The names of the queries are made of A-labels, RFC 5891, section 5.
        let question = &match ascii_question(question) {
            Ok(question) => question,
            Err(error) => {
                let promise = CompletableFuture::new();
                promise.complete_exceptionally(error);
                return LookupAction::new(promise);
            }
        };
        let records = self.records(question);
        if !records.is_empty() {
            return LookupAction::new(CompletableFuture::completed_future(records));
        }
        // The other types of localhost names have no records and are never asked, RFC 6761, section 6.3.
        if is_localhost(&question.name) {
            let error = UnknownHostError::new(format!("Missing record for name {}", question.name));
            let error = io::Error::new(io::ErrorKind::NotFound, error);
            return LookupAction::new(CompletableFuture::failed_future(error));
        }
        let promise = CompletableFuture::new();
        match self.client.channel() {
            Ok(channel) => {
                self.release_when_done(&promise, &channel);
                record_lookup(
                    self,
                    channel,
                    question,
                    additional_records.to_vec(),
                    promise.clone(),
                );
            }
            Err(error) => {
                promise.complete_exceptionally(error);
            }
        }
        LookupAction::new(promise)
    }

    fn lookup_addresses(
        &self,
        inet_host: Option<&str>,
        additional_records: &[Record],
    ) -> io::Result<Known> {
        // If an empty hostname is used we should use "localhost".
        let host = inet_host.unwrap_or_default();
        if host.is_empty() {
            return Ok(Known::Addresses(vec![self.policy().loopback()]));
        }
        // The inet_host may be a String that contains an ipaddress.
        if let Some(address) = parse_address(host) {
            return Ok(Known::Addresses(vec![address]));
        }
        let hostname = encode_idn(host)?;
        let local = self.local_addresses(&hostname, self.policy());
        if !local.is_empty() {
            return Ok(Known::Addresses(local));
        }
        match self.cached(&hostname, additional_records) {
            Some(addresses) => addresses.map(Known::Addresses),
            None => Ok(Known::Ask(hostname)),
        }
    }

    fn policy(&self) -> LookupPolicy {
        self.client.session_config().lookup_policy
    }

    fn local_addresses(&self, name: &str, policy: LookupPolicy) -> Vec<IpAddr> {
        let addresses = self.element_provider.elements_by_name(name, policy);
        if addresses.is_empty() && is_localhost(name) {
            vec![policy.loopback()]
        } else {
            addresses
        }
    }

    fn records(&self, question: &Question) -> Vec<Record> {
        // Respect /etc/hosts as well if the record type is A or AAAA.
        let ipv4 = question.rrtype == RecordType::A;
        if !ipv4 && question.rrtype != RecordType::AAAA {
            return Vec::new();
        }
        // The type of the question decides the address family, not the lookup policy.
        let policy = if ipv4 {
            LookupPolicy::IPV4_ONLY
        } else {
            LookupPolicy::IPV6_ONLY
        };
        let mut records = Vec::new();
        for address in self.local_addresses(&question.name, policy) {
            let rdata = match address {
                IpAddr::V4(address) if ipv4 => RData::A(address),
                IpAddr::V6(address) if !ipv4 => RData::Aaaa(address),
                _ => continue,
            };
            records.push(Record {
                name: question.name.clone(),
                rrtype: question.rrtype,
                rrclass: ClassCode::IN,
                ttl: ELEMENT_TTL,
                rdata,
            });
        }
        records
    }

    pub(crate) fn cached(
        &self,
        name: &str,
        additional_records: &[Record],
    ) -> Option<io::Result<Vec<IpAddr>>> {
        let session = self.client.session_config();
        // The names are checked in the order of the lookup. A failure only means that this name does not exist,
        // the lookup goes on with the next one, but a name that is not cached has to be asked first.
        let mut last = None;
        for candidate in candidates(name, &session.search, session.ndots) {
            match self.cached_addresses(&candidate, additional_records)? {
                Ok(addresses) => return Some(Ok(addresses)),
                Err(error) => last = Some(error),
            }
        }
        last.map(Err)
    }

    // The addresses are selected while the cache is locked, so a hit copies nothing but the addresses.
    pub(crate) fn cached_addresses(
        &self,
        name: &str,
        additional_records: &[Record],
    ) -> Option<io::Result<Vec<IpAddr>>> {
        let policy = self.policy();
        self.address_cache
            .elements_by_name_with(name, additional_records, |nodes| {
                let first = nodes.first()?;
                match first.error() {
                    Some(cause) => Some(Err(cause)),
                    None => {
                        let addresses = policy.select(nodes.iter().filter_map(CacheNode::address));
                        (!addresses.is_empty()).then_some(Ok(addresses))
                    }
                }
            })
    }
}

fn parse_address(host: &str) -> Option<IpAddr> {
    let mut host = host;
    if host.starts_with('[') && host.ends_with(']') {
        host = &host[1..host.len() - 1];
    }
    host.parse().ok()
}

fn ascii_question(question: &Question) -> io::Result<Cow<'_, Question>> {
    if question.name.is_ascii() {
        return Ok(Cow::Borrowed(question));
    }
    Ok(Cow::Owned(Question {
        name: encode_idn(&question.name)?,
        ..question.clone()
    }))
}

fn encode_idn(input: &str) -> io::Result<String> {
    let mut ascii = idna::domain_to_ascii(input).map_err(|error| {
        check(format!(
            "Provided host name {input:?} is not valid: {error:?}"
        ))
    })?;
    let labels = ascii.strip_suffix('.').unwrap_or(&ascii);
    let malformed = input != "."
        && labels
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63);
    if malformed {
        return Err(check(format!(
            "Provided host name {input:?} is not valid: a label is empty or too long"
        )));
    }
    if input.ends_with('.') && !ascii.ends_with('.') {
        ascii.push('.');
    }
    Ok(ascii)
}
