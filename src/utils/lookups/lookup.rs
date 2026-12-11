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
use crate::entities::inet_socket_address::InetSocketAddress;
use crate::entities::message::{Message, Question};
use crate::entities::record::Record;
use crate::entities::record_type::RecordType;
use crate::entities::response_code::ResponseCode;
use crate::errors::context_error::ContextError;
use crate::errors::unknown_host_error::{UnknownHostError, create_error_response, has_cause};
use crate::hooks::work::{Work, WorkTask, listeners_raw};
use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
use crate::interactions::request::Channel;
use crate::requests::requester::Requester;
use crate::utils::cache::global_cache_view::GlobalCacheView;
use crate::utils::config::lookup_config::DNS_PORT;
use crate::utils::lock::lock;
use crate::utils::lookups::helpers::{
    alias_ttl, candidates, chain_end, cnames, leads_to, negative, resolve,
};
use crate::utils::lookups::origin_history::OriginHistory;
use crate::utils::name::{is_subdomain, qualified};
use crate::utils::task::run_async;
use libudp::utils::concurrent::{CompletableFuture, Outcome};
use log::debug;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod context;

use context::{CallbackContext, Combiner, ConnectionData, Failure, Step};

type DelayedCompletableFuture = CompletableFuture<InteractionCallbackResponse>;

pub(crate) fn address_lookup(
    requester: &Arc<Requester>,
    channel: Arc<dyn Channel>,
    name: &str,
    additional_records: Vec<Record>,
    promise: CompletableFuture<Vec<IpAddr>>,
) {
    let lookup = Lookup::new(requester, channel, additional_records, &promise, name, None);
    queue(requester, lookup, promise, |lookup, records| {
        lookup.addresses(&records)
    });
}

pub(crate) fn record_lookup(
    requester: &Arc<Requester>,
    channel: Arc<dyn Channel>,
    question: &Question,
    additional_records: Vec<Record>,
    promise: CompletableFuture<Vec<Record>>,
) {
    let lookup = Lookup::new(
        requester,
        channel,
        additional_records,
        &promise,
        &question.name,
        Some(question),
    );
    queue(requester, lookup, promise, |_, records| records);
}

fn queue<R: Send + 'static>(
    requester: &Requester,
    lookup: Arc<Lookup>,
    promise: CompletableFuture<R>,
    convert: impl FnOnce(&Lookup, Vec<Record>) -> R + Send + 'static,
) {
    // Run the resolution on the event pool as we may need to submit multiple queries.
    run_async(requester.client(), async move {
        match lookup.search().await {
            Ok(records) => promise.complete(convert(&lookup, records)),
            Err(error) => promise.fail(error),
        };
    });
}

struct Lookup {
    context: Arc<CallbackContext>,
    types: Vec<RecordType>,
    name: String,
    rrclass: ClassCode,
    parent: bool,
    cname_cache: Option<GlobalCacheView>,
}

impl Lookup {
    fn new<R: Send + 'static>(
        requester: &Arc<Requester>,
        channel: Arc<dyn Channel>,
        additional_records: Vec<Record>,
        promise: &CompletableFuture<R>,
        name: &str,
        question: Option<&Question>,
    ) -> Arc<Self> {
        let context = Arc::new(CallbackContext {
            requester: Arc::clone(requester),
            channel,
            additional_records,
            permits: Mutex::new(requester.client().session_config().max_query_count),
            is_cancelled: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(0),
            owners: Mutex::new(HashMap::new()),
        });
        let hook = Arc::clone(&context);
        promise.when_complete(move |outcome| {
            if outcome == Outcome::Cancelled {
                hook.cancel();
            }
        });
        Arc::new(Self::of(context, name, question))
    }

    fn of(context: Arc<CallbackContext>, name: &str, question: Option<&Question>) -> Self {
        let session = context.requester.client().session_config();
        let mut types = session.lookup_policy.record_types().to_vec();
        let mut rrclass = ClassCode::IN;
        let mut cname_cache = None;
        if let Some(question) = question {
            types = vec![question.rrtype];
            rrclass = question.rrclass;
            cname_cache =
                Some(GlobalCacheView::new(Duration::ZERO, Duration::from_nanos(1)).unwrap());
        }
        Self {
            types,
            name: name.to_owned(),
            rrclass,
            parent: false,
            cname_cache,
            context,
        }
    }

    fn requester(&self) -> &Arc<Requester> {
        &self.context.requester
    }

    fn is_caching(&self) -> bool {
        self.cname_cache.is_none()
    }

    fn cname_cache(&self) -> &GlobalCacheView {
        match &self.cname_cache {
            Some(cache) => cache,
            None => self.requester().cname_cache(),
        }
    }

    fn addresses(&self, records: &[Record]) -> Vec<IpAddr> {
        let mut addresses = Vec::new();
        for address in records.iter().filter_map(Record::address) {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        self.requester()
            .client()
            .session_config()
            .lookup_policy
            .select(addresses)
    }

    async fn search(self: &Arc<Self>) -> io::Result<Vec<Record>> {
        let session = self.requester().client().session_config();
        let candidates = candidates(&self.name, &session.search, session.ndots);
        if candidates.len() == 1 {
            return self.lookup(&self.name).await;
        }

        let mut last = None;
        for candidate in candidates {
            match self.candidate(&candidate).await {
                Ok(records) => return Ok(records),
                Err(error) if has_cause(&error) => return Err(self.invalid_search(error)),
                Err(error) => last = Some(error),
            }
        }
        Err(self.invalid_search(last.unwrap()))
    }

    fn invalid_search(&self, cause: io::Error) -> io::Error {
        let scopes = &self.requester().client().session_config().search;
        let error = UnknownHostError::with_cause(
            format!(
                "Could not resolve {} with the types {:?} and the search domains {scopes:?}",
                self.name, self.types
            ),
            ContextError::shared(Arc::new(cause)),
        );
        io::Error::new(io::ErrorKind::NotFound, error)
    }

    async fn candidate(self: &Arc<Self>, name: &str) -> io::Result<Vec<Record>> {
        if name.len() - usize::from(name.ends_with('.')) > 253 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                UnknownHostError::new(name),
            ));
        }
        let mut cached = None;
        if self.is_caching() {
            cached = self
                .requester()
                .cached_addresses(name, &self.context.additional_records);
        }
        match cached {
            Some(cached) => Ok(cached?
                .into_iter()
                .map(|address| Record::from_address(name, address))
                .collect()),
            None => self.lookup(name).await,
        }
    }

    async fn lookup(self: &Arc<Self>, name: &str) -> io::Result<Vec<Record>> {
        // Resolve from the target cache until there is no more cname entry cached.
        let value = resolve(self.cname_cache(), name)?;
        let combiner = Combiner::new(self.types.len());
        let origins = self.origins(&value);
        for &code in &self.types {
            let question = Question {
                name: qualified(&value),
                rrtype: code,
                rrclass: self.rrclass,
            };
            let chain = Arc::clone(self).execute(
                Arc::clone(&combiner),
                name.to_owned(),
                question,
                origins.clone(),
            );
            run_async(self.requester().client(), chain);
        }
        combiner.done.clone().await.ok();
        combiner.stopped.store(true, Ordering::SeqCst);

        let (records, cause, failure_age, uncertain) = {
            let mut state = lock(&combiner.state);
            (
                std::mem::take(&mut state.records),
                state.cause.take(),
                state.failure_age,
                state.uncertain,
            )
        };
        if !records.is_empty() {
            return Ok(records);
        }
        let message = format!("Could not resolve {name}!");
        let mut ttl = None;
        let error = match cause {
            Some(cause) => {
                let negative = cause.nxdomain || (cause.cacheable && !uncertain);
                // Other failures are kept for a short time to not flood the servers, RFC 2308, section 7, and
                // RFC 9520.
                ttl = Some(negative.then_some(failure_age));
                UnknownHostError::with_cause(message, ContextError::shared(cause.error))
            }
            None => UnknownHostError::new(message),
        };
        let error = io::Error::new(io::ErrorKind::NotFound, error);
        let cancelled = self.context.is_cancelled.load(Ordering::SeqCst);
        if let Some(ttl) = ttl.filter(|_| self.is_caching() && !cancelled) {
            let cache = self.requester().address_cache();
            let records = &self.context.additional_records;
            match ttl {
                Some(ttl) => cache.cache_failure(name, records, &error, ttl),
                None => {
                    let expiry = self.requester().client().session_config().failure_expiry;
                    cache.cache_failure_for(name, records, &error, expiry)
                }
            };
        }
        Err(error)
    }

    fn is_stopped(&self, combiner: &Combiner) -> bool {
        combiner.stopped.load(Ordering::SeqCst) || self.context.is_cancelled.load(Ordering::SeqCst)
    }

    async fn execute(
        self: Arc<Self>,
        combiner: Arc<Combiner>,
        cache_name: String,
        mut question: Question,
        mut origins: Vec<InetSocketAddress>,
    ) {
        let mut end = ConnectionData {
            records: Vec::new(),
            cause: None,
            failure_age: Duration::MAX,
            priority: false,
            alias_ttl: u32::MAX,
        };
        let attempts = self.requester().client().session_config().attempts;
        let mut round = 1;
        let mut index = 0;
        while !self.is_stopped(&combiner) {
            if index >= origins.len() {
                // The servers are asked again until the attempts are used up, see `attempts` in resolv.conf(5).
                if round >= attempts || origins.is_empty() {
                    break;
                }
                round += 1;
                index = 0;
            }
            let socket = origins[index].socket_addr();
            if socket.is_none() {
                let host = origins[index].host_string().into_owned();
                match self.resolve_addresses(&host).await {
                    Ok(addresses) if !addresses.is_empty() => {
                        origins = merge_vararg(&addresses, &origins, index);
                    }
                    // Ignore the server and try the next one...
                    _ => index += 1,
                }
                continue;
            }
            let server = socket.unwrap();
            if !self.context.channel.is_reachable(server) {
                // The answers of the other servers are kept, so the search goes on with the next name.
                index += 1;
                continue;
            }
            if !self.context.acquire() {
                break;
            }
            let sent = self.send(&combiner, &mut question, server).await;
            if sent.is_none() {
                break;
            }
            let (mut work, result) = sent.unwrap();
            let content = match result {
                Ok(response) => response,
                Err(error) => {
                    // Server did not respond or I/O error occurred; try again.
                    end.fail(&mut work, error);
                    index += 1;
                    continue;
                }
            };
            let mut message = content.into_message();
            work.read(&mut message);
            let step = self.handle_response(
                &mut work,
                &question,
                &cache_name,
                &origins[index],
                &mut message,
                &mut end,
            );
            match step {
                Step::Skip => index += 1,
                Step::Cancel | Step::Done => break,
                Step::Redirect(list) => {
                    origins = list;
                    (index, round) = (0, 1);
                }
                Step::Follow(alias, list) => {
                    question = alias;
                    origins = list;
                    (index, round) = (0, 1);
                }
            }
        }
        combiner.finish(end);
    }

    async fn send(
        &self,
        combiner: &Combiner,
        question: &mut Question,
        server: SocketAddr,
    ) -> Option<(WorkTask, io::Result<InteractionCallbackResponse>)> {
        let chain = listeners_raw(self.requester().listener_proxy().provide(question));
        let mut work = WorkTask::new(Arc::clone(&chain));
        work.write(question);
        if let Some(records) = work.take_reply() {
            let message = Message {
                response: true,
                authoritative: true,
                questions: vec![question.clone()],
                answers: records,
                ..Message::default()
            };
            let local = SocketAddr::from(([0, 0, 0, 0], 0));
            let response = InteractionCallbackResponse::new(message, local, Some(server));
            return Some((work, Ok(response)));
        }
        let response = DelayedCompletableFuture::new();
        let id = self.context.add(&response);
        self.requester().request_on(
            &self.context.channel,
            server,
            question.clone(),
            self.context.additional_records.clone(),
            response.clone(),
            chain,
        );
        let result = response.clone().await;
        self.context.remove(id);
        if self.is_stopped(combiner) || response.is_cancelled() {
            work.on_cancelled(*lock(&self.context.permits));
            return None;
        }
        Some((work, result))
    }

    fn resolve_addresses<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let cache = self
                .requester()
                .cached(host, &self.context.additional_records);
            if let Some(cached) = cache {
                return cached;
            }
            let lookup = Arc::new(Self {
                parent: true,
                ..Self::of(Arc::clone(&self.context), host, None)
            });
            Ok(lookup.addresses(&lookup.search().await?))
        })
    }

    fn handle_response(
        &self,
        work: &mut WorkTask,
        question: &Question,
        cache_name: &str,
        server: &InetSocketAddress,
        response: &mut Message,
        end: &mut ConnectionData,
    ) -> Step {
        let code = response.rcode;
        if code == ResponseCode::NXDOMAIN {
            return self.handle_failure(work, question, response, end);
        }
        if code != ResponseCode::NOERROR {
            // Retry with the next server if the server did not tell us that the domain does not exist.
            work.on_error_response(code);
            end.cause = create_error_response(code).map(Failure::new);
            return Step::Skip;
        }

        // Check if we have answers, if not this may be a non authority NS and so redirects must be handled.
        if let Some(history) = self.referral(server, question, response) {
            // The returned list may contain unresolved addresses that will be resolved on the fly.
            let list = self.history(server, question, response, history);
            work.on_channel_update_parent(&list);
            return Step::Redirect(list);
        }
        let names = match cnames(&question.name, response, self.cname_cache()) {
            Ok(names) => names,
            Err(error) => {
                end.fail(work, error);
                return Step::Skip;
            }
        };
        if question.rrtype == RecordType::CNAME {
            return self.flat_map(work, question, names, end);
        }
        if !self.types.contains(&question.rrtype) {
            let message = format!(
                "Received response in unexpected record type! Type {:?}",
                question.rrtype
            );
            debug!("{message}");
            work.on_failure(&io::Error::other(message));
            return Step::Skip;
        }

        // We followed a CNAME chain that was part of the response without any extra queries. This is checked
        // before the answers are moved out of the response.
        let mentioned = names.is_empty() || self.is_mentioned(question, response, &names);
        end.alias_ttl = end
            .alias_ttl
            .min(alias_ttl(&question.name, response, &names));
        let answers = std::mem::take(&mut response.answers);
        let records = self.records(work, question, answers, &names, cache_name, end.alias_ttl);
        let found = !records.is_empty();
        // If we found the correct result we can just stop here without following any extra CNAME records in the
        // response.
        if found && mentioned {
            end.priority = records.iter().any(|record| self.is_priority(record));
            end.records.extend(records);
            work.on_success();
            return Step::Done;
        }
        end.records.extend(records);
        // A negative answer with the SOA record of the zone is final, also at the end of a chain of aliases,
        // RFC 2308, section 2.2.
        let age = negative(&chain_end(&question.name, &names), response);
        if names.is_empty() || (!found && age.is_some()) {
            end.keep_age(age);
            debug!("Missing record for name {}", question.name);
            let error = io::Error::new(
                io::ErrorKind::NotFound,
                UnknownHostError::new(format!("Missing record for name {}", question.name)),
            );
            work.on_failure(&error);
            return match age {
                Some(_) => {
                    end.cause = Some(Failure::cacheable(error));
                    Step::Cancel
                }
                None => {
                    end.cause = Some(Failure::new(error));
                    Step::Skip
                }
            };
        }
        // We also got a CNAME so we need to ensure we also query it.
        work.on_success();
        self.flat_map(work, question, names, end)
    }

    fn handle_failure(
        &self,
        work: &mut WorkTask,
        question: &Question,
        response: &Message,
        end: &mut ConnectionData,
    ) -> Step {
        // The name error is about the last name of the chain of aliases, RFC 2308, section 2.1.
        let names = cnames(&question.name, response, self.cname_cache()).unwrap_or_default();
        end.alias_ttl = end
            .alias_ttl
            .min(alias_ttl(&question.name, response, &names));
        let age = negative(&chain_end(&question.name, &names), response);
        end.keep_age(age);
        debug!("Unknown Domain: {}", question.name);
        work.on_failure(&unknown_domain());
        if age.is_some() {
            end.cause = Some(Failure::nxdomain(unknown_domain()));
            Step::Cancel
        } else if !response.authoritative {
            // Try with the next server if is not authoritative for the domain.
            end.cause = create_error_response(response.rcode).map(Failure::new);
            Step::Skip
        } else {
            // Failed with NX cause - distinction between NXDOMAIN vs a timeout
            end.cause = Some(Failure::new(unknown_domain()));
            Step::Cancel
        }
    }

    fn flat_map(
        &self,
        work: &mut WorkTask,
        question: &Question,
        mut names: HashMap<String, String>,
        end: &mut ConnectionData,
    ) -> Step {
        let mut target = None;
        let mut next = question.name.to_ascii_lowercase();
        while let Some(alias) = names.remove(&next) {
            target = Some(alias.clone());
            next = alias;
        }
        if target.is_none() {
            debug!("Missing CNAME for name {}", question.name);
            work.on_failure(&io::Error::new(
                io::ErrorKind::NotFound,
                UnknownHostError::new(format!("Missing CNAME for name {}", question.name)),
            ));
            return Step::Skip;
        }
        let target = target.unwrap();
        // Resolve the host name in the record into the real host name.
        match resolve(self.cname_cache(), &target) {
            Ok(value) => {
                let alias = Question {
                    name: value.clone(),
                    rrtype: question.rrtype,
                    rrclass: self.rrclass,
                };
                work.on_update_global_name(&alias);
                Step::Follow(alias, self.origins(&value))
            }
            Err(error) => {
                end.fail(work, error);
                Step::Cancel
            }
        }
    }

    fn is_priority(&self, record: &Record) -> bool {
        let session = self.requester().client().session_config();
        if !self.is_caching() || !session.early_enabled {
            return false;
        }
        match record.address() {
            Some(address) => {
                address.to_canonical().is_ipv6() == session.lookup_policy.prefers_ipv6()
            }
            None => false,
        }
    }

    fn records(
        &self,
        work: &mut WorkTask,
        question: &Question,
        answers: Vec<Record>,
        names: &HashMap<String, String>,
        cache_name: &str,
        alias_ttl: u32,
    ) -> Vec<Record> {
        let from = question.name.to_ascii_lowercase();
        let mut records = Vec::new();
        for record in answers {
            let address = record.address();
            let mut rejected = false;
            if let Some(address) = address {
                rejected = !work.filter(address);
            }
            let skipped = rejected
                || !self.types.contains(&record.rrtype)
                || !answers_question(question, &record)
                || !self.is_valid(&from, &record, names)
                || (self.is_caching() && address.is_none());
            if skipped {
                continue;
            }
            if let Some(address) = address.filter(|_| self.is_caching()) {
                self.requester().address_cache().cache(
                    cache_name,
                    &self.context.additional_records,
                    address,
                    Duration::from_secs(u64::from(record.ttl.min(alias_ttl))),
                );
            }
            records.push(record);
            // Note that we do not break from the loop here, so we decode/cache all A/AAAA records.
        }
        records
    }

    fn is_mentioned(
        &self,
        question: &Question,
        response: &Message,
        names: &HashMap<String, String>,
    ) -> bool {
        let from = question.name.to_ascii_lowercase();
        response.answers.iter().any(|record| {
            self.types.contains(&record.rrtype)
                && !from.eq_ignore_ascii_case(&record.name)
                && leads_to(&from, &record.name.to_ascii_lowercase(), names)
        })
    }

    fn is_valid(&self, from: &str, record: &Record, names: &HashMap<String, String>) -> bool {
        if from.eq_ignore_ascii_case(&record.name) {
            return true;
        }
        let to = record.name.to_ascii_lowercase();
        leads_to(from, &to, names)
            || self
                .requester()
                .client()
                .session_config()
                .search
                .iter()
                .filter(|scope| !scope.is_empty())
                .any(|scope| to == format!("{from}{}", qualified(scope)))
    }

    fn origins(&self, name: &str) -> Vec<InetSocketAddress> {
        let list = self.cached_origins(name);
        if list.is_empty() {
            self.requester().origin_provider().elements_by_name(name)
        } else {
            list
        }
    }

    fn cached_origins(&self, name: &str) -> Vec<InetSocketAddress> {
        if self.parent {
            return Vec::new();
        }
        let cache = self.requester().origin_cache();
        let mut rest = qualified(name);
        while let Some((_, zone)) = rest.split_once('.') {
            match zone.find('.') {
                None => break,
                Some(dot) if dot + 1 == zone.len() => break,
                Some(_) => {}
            }
            let origins = cache.elements_by_name(zone);
            if !origins.is_empty() {
                return origins;
            }
            rest = zone.to_owned();
        }
        Vec::new()
    }

    /// The zone the server was asked for, the root zone for the configured servers.
    fn owner(&self, server: &InetSocketAddress) -> Option<String> {
        match server.host() {
            None => Some(".".to_owned()),
            Some(host) => lock(&self.context.owners)
                .get(&host.to_ascii_lowercase())
                .cloned(),
        }
    }

    /// A referral is a response without answers, without authority and without SOA record, whose name servers
    /// are below the zone of the server, RFC 1034, section 4.3.2, and RFC 2308, section 2.2.
    fn referral(
        &self,
        server: &InetSocketAddress,
        question: &Question,
        response: &Message,
    ) -> Option<OriginHistory> {
        let negative = response
            .authority
            .iter()
            .any(|record| record.rrtype == RecordType::SOA);
        if !response.answers.is_empty() || response.authoritative || negative {
            return None;
        }
        let history = OriginHistory::parse(&question.name, response)?;
        let below = match (self.owner(server), history.owner()) {
            (Some(owner), Some(zone)) => zone != qualified(&owner) && is_subdomain(zone, &owner),
            _ => true,
        };
        below.then_some(history)
    }

    fn history(
        &self,
        server: &InetSocketAddress,
        question: &Question,
        response: &Message,
        mut history: OriginHistory,
    ) -> Vec<InetSocketAddress> {
        if let Some(zone) = self.owner(server) {
            history.set_owner(&zone);
        }
        let cache = self.requester().origin_cache();
        let policy = self.requester().client().session_config().lookup_policy;
        for record in &response.additional {
            if let Some(address) = record.address() {
                if policy.select([address]).is_empty() {
                    continue;
                }
            }
            // We may have multiple ADDITIONAL entries for the same nameserver name. For example one AAAA and one A
            // record.
            history.update_address(record, cache);
        }
        // Process all unresolved nameservers as well.
        history.finish(self.requester().address_cache(), cache);

        let mut list = cache.elements_by_name(&question.name);
        if list.is_empty() {
            // If there is no cache hit (which may be the case for example when an OriginCacheView that stores nothing is
            // used), we will just directly use the provided nameservers.
            list = history.history();
            list.sort_by_key(|address| policy.rank_origin(address));
        }
        if let Some(zone) = history.owner() {
            let mut owners = lock(&self.context.owners);
            for host in list.iter().filter_map(InetSocketAddress::host) {
                owners.insert(host.to_ascii_lowercase(), zone.to_owned());
            }
        }
        list
    }
}

fn merge_vararg(
    addresses: &[IpAddr],
    list: &[InetSocketAddress],
    index: usize,
) -> Vec<InetSocketAddress> {
    let mut copy = list[..index].to_vec();
    copy.extend(
        addresses
            .iter()
            .map(|&address| InetSocketAddress::new(address, DNS_PORT)),
    );
    copy.extend_from_slice(&list[index + 1..]);
    copy
}

fn unknown_domain() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        UnknownHostError::new("Unknown Domain"),
    )
}

/// Whether the type and the class of the record match the question, RFC 1035, section 4.3.2.
fn answers_question(question: &Question, record: &Record) -> bool {
    (question.rrtype == RecordType::ANY || record.rrtype == question.rrtype)
        && (question.rrclass == ClassCode::ANY || record.rrclass == question.rrclass)
}

#[cfg(test)]
mod tests {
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
            let answer =
                |message: &mut Message| message.answers = vec![a("example.com.", "192.0.2.7")];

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
        fn other_address_family() {
            let setup = setup(&["[2001:db8::1]:53", FIRST], |_| {});
            setup
                .fixture
                .channel
                .ipv4_only
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let action = setup
                .requester
                .retrieve_all_by_name(Some("example.com"), &[]);

            setup.reply(0, nxdomain);

            let error = action.complete().unwrap_err();
            assert!(!has_cause(&error));
            let servers: Vec<SocketAddr> = setup.sent().iter().map(|(server, _)| *server).collect();
            assert_eq!(servers, [FIRST.parse().unwrap()]);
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

            let uncached =
                super::setup(&[FIRST], |session| session.failure_expiry = Duration::ZERO);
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

            let error =
                io::Error::new(io::ErrorKind::NotFound, UnknownHostError::new("db.example"));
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
}
