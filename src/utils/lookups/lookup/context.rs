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

use super::DelayedCompletableFuture;
use crate::entities::inet_socket_address::InetSocketAddress;
use crate::entities::message::Question;
use crate::entities::record::Record;
use crate::hooks::work::{Work, WorkTask};
use crate::interactions::request::Channel;
use crate::requests::requester::Requester;
use crate::utils::lock::lock;
use libudp::utils::concurrent::CompletableFuture;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub(super) struct Failure {
    pub(super) error: Arc<io::Error>,
    pub(super) cacheable: bool,
    pub(super) nxdomain: bool,
}

impl Failure {
    pub(super) fn new(error: io::Error) -> Self {
        Self {
            error: Arc::new(error),
            cacheable: false,
            nxdomain: false,
        }
    }

    /// A negative answer for the type of the question, RFC 2308, section 2.2.
    pub(super) fn cacheable(error: io::Error) -> Self {
        Self {
            cacheable: true,
            ..Self::new(error)
        }
    }

    /// A negative answer for every type of the name, RFC 2308, section 2.1.
    pub(super) fn nxdomain(error: io::Error) -> Self {
        Self {
            nxdomain: true,
            ..Self::cacheable(error)
        }
    }
}

pub(super) struct CallbackContext {
    pub(super) requester: Arc<Requester>,
    pub(super) channel: Arc<dyn Channel>,
    pub(super) additional_records: Vec<Record>,
    pub(super) permits: Mutex<Option<usize>>,
    pub(super) is_cancelled: AtomicBool,
    pub(super) requests: Mutex<Vec<(u64, DelayedCompletableFuture)>>,
    pub(super) next_id: AtomicU64,
    pub(super) owners: Mutex<HashMap<String, String>>,
}

impl CallbackContext {
    pub(super) fn cancel(&self) {
        self.is_cancelled.store(true, Ordering::SeqCst);
        let requests = std::mem::take(&mut *lock(&self.requests));
        for (_, response) in requests {
            response.cancel();
        }
    }

    pub(super) fn add(&self, response: &DelayedCompletableFuture) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        lock(&self.requests).push((id, response.clone()));
        if self.is_cancelled.load(Ordering::SeqCst) {
            response.cancel();
        }
        id
    }

    pub(super) fn remove(&self, id: u64) {
        lock(&self.requests).retain(|(tracked, _)| *tracked != id);
    }

    pub(super) fn acquire(&self) -> bool {
        match &mut *lock(&self.permits) {
            None => true,
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
        }
    }
}

pub(super) struct Combiner {
    pub(super) stopped: AtomicBool,
    pub(super) state: Mutex<State>,
    pub(super) done: CompletableFuture<()>,
}

pub(super) struct State {
    pub(super) records: Vec<Record>,
    pub(super) pending: usize,
    pub(super) cause: Option<Failure>,
    pub(super) failure_age: Duration,
    pub(super) uncertain: bool,
}

impl Combiner {
    pub(super) fn new(lookups: usize) -> Arc<Self> {
        Arc::new(Self {
            stopped: AtomicBool::new(false),
            state: Mutex::new(State {
                records: Vec::new(),
                pending: lookups,
                cause: None,
                failure_age: Duration::MAX,
                uncertain: false,
            }),
            done: CompletableFuture::new(),
        })
    }

    pub(super) fn finish(&self, end: ConnectionData) {
        let finished = {
            let mut state = lock(&self.state);
            // A type without records and without a negative answer leaves the name open, RFC 2308, section 5.
            state.uncertain |=
                end.records.is_empty() && !end.cause.as_ref().is_some_and(|cause| cause.cacheable);
            state.records.extend(end.records);
            state.failure_age = state.failure_age.min(end.failure_age);
            let rank = |cause: &Failure| u8::from(cause.cacheable) + u8::from(cause.nxdomain);
            match (&state.cause, end.cause) {
                (_, None) => {}
                (Some(old), Some(new)) if rank(old) > rank(&new) => {}
                (_, Some(new)) => state.cause = Some(new),
            }
            state.pending -= 1;
            state.pending == 0 || end.priority
        };
        if finished {
            self.done.complete(());
        }
    }
}

pub(super) struct ConnectionData {
    pub(super) records: Vec<Record>,
    pub(super) cause: Option<Failure>,
    pub(super) failure_age: Duration,
    pub(super) priority: bool,
    /// The smallest TTL of the aliases that were followed, the records behind them may not live longer.
    pub(super) alias_ttl: u32,
}

impl ConnectionData {
    pub(super) fn fail(&mut self, work: &mut WorkTask, error: io::Error) {
        work.on_failure(&error);
        self.cause = Some(Failure::new(error));
    }

    /// Keeps the time for which a negative answer may be cached, at most as long as the aliases that led to it.
    pub(super) fn keep_age(&mut self, age: Option<Duration>) {
        let alias = Duration::from_secs(u64::from(self.alias_ttl));
        let age = age.map_or(Duration::MAX, |age| age.min(alias));
        self.failure_age = self.failure_age.min(age);
    }
}

pub(super) enum Step {
    Skip,
    Cancel,
    Done,
    Redirect(Vec<InetSocketAddress>),
    Follow(Question, Vec<InetSocketAddress>),
}
