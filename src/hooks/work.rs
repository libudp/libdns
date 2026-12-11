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

use crate::entities::inet_socket_address::InetSocketAddress;
use crate::entities::message::{Message, Question};
use crate::entities::record::Record;
use crate::entities::response_code::ResponseCode;
use crate::hooks::connection_listener::ConnectionListener;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};

pub(crate) type Chain = Arc<[Arc<dyn ConnectionListener>]>;

/// One empty chain shared by every query without listeners.
static EMPTY: LazyLock<Chain> = LazyLock::new(|| Arc::from(Vec::new()));

pub(crate) fn empty() -> Chain {
    Arc::clone(&EMPTY)
}

pub(crate) fn listeners_raw(listeners: Vec<Arc<dyn ConnectionListener>>) -> Chain {
    if listeners.is_empty() {
        empty()
    } else {
        listeners.into()
    }
}

/// Type representing a pending query.
///
/// Every method calls the same method of the next [`ConnectionListener`] of the query.
pub trait Work {
    /// Calls [`ConnectionListener::write`] of the next listener.
    fn write(&mut self, question: &mut Question);

    /// Calls [`ConnectionListener::read`] of the next listener.
    fn read(&mut self, message: &mut Message);

    /// Calls [`ConnectionListener::on_request`] of the next listener.
    fn on_request(&mut self, address: SocketAddr, result: Result<(), &io::Error>);

    /// Calls [`ConnectionListener::on_cancelled`] of the next listener.
    fn on_cancelled(&mut self, remaining: Option<usize>);

    /// Calls [`ConnectionListener::on_channel_update_parent`] of the next listener.
    fn on_channel_update_parent(&mut self, addresses: &[InetSocketAddress]);

    /// Calls [`ConnectionListener::on_update_global_name`] of the next listener.
    fn on_update_global_name(&mut self, question: &Question);

    /// Calls [`ConnectionListener::on_error_response`] of the next listener.
    fn on_error_response(&mut self, code: ResponseCode);

    /// Calls [`ConnectionListener::on_failure`] of the next listener.
    fn on_failure(&mut self, cause: &io::Error);

    /// Calls [`ConnectionListener::filter`] of the next listener. Returns `true` if there is no listener left.
    fn filter(&mut self, address: IpAddr) -> bool;

    /// Calls [`ConnectionListener::on_success`] of the next listener.
    fn on_success(&mut self);

    /// Responds to the query with the provided records, the query is not sent.
    fn on_reply(&mut self, records: Vec<Record>);
}

pub(crate) struct WorkTask {
    chain: Chain,
    index: usize,
    answer: Option<Vec<Record>>,
}

impl WorkTask {
    pub(crate) fn new(chain: Chain) -> Self {
        Self {
            chain,
            index: 0,
            answer: None,
        }
    }

    pub(crate) fn take_reply(&mut self) -> Option<Vec<Record>> {
        self.answer.take()
    }

    fn next(&mut self) -> Option<Arc<dyn ConnectionListener>> {
        let listener = self.chain.get(self.index).cloned()?;
        self.index += 1;
        Some(listener)
    }
}

impl Work for WorkTask {
    fn write(&mut self, question: &mut Question) {
        if let Some(listener) = self.next() {
            listener.write(self, question);
            self.index -= 1;
        }
    }

    fn read(&mut self, message: &mut Message) {
        if let Some(listener) = self.next() {
            listener.read(self, message);
            self.index -= 1;
        }
    }

    fn on_request(&mut self, address: SocketAddr, result: Result<(), &io::Error>) {
        if let Some(listener) = self.next() {
            listener.on_request(self, address, result);
            self.index -= 1;
        }
    }

    fn on_cancelled(&mut self, remaining: Option<usize>) {
        if let Some(listener) = self.next() {
            listener.on_cancelled(self, remaining);
            self.index -= 1;
        }
    }

    fn on_channel_update_parent(&mut self, addresses: &[InetSocketAddress]) {
        if let Some(listener) = self.next() {
            listener.on_channel_update_parent(self, addresses);
            self.index -= 1;
        }
    }

    fn on_update_global_name(&mut self, question: &Question) {
        if let Some(listener) = self.next() {
            listener.on_update_global_name(self, question);
            self.index -= 1;
        }
    }

    fn on_error_response(&mut self, code: ResponseCode) {
        if let Some(listener) = self.next() {
            listener.on_error_response(self, code);
            self.index -= 1;
        }
    }

    fn on_failure(&mut self, cause: &io::Error) {
        if let Some(listener) = self.next() {
            listener.on_failure(self, cause);
            self.index -= 1;
        }
    }

    fn filter(&mut self, address: IpAddr) -> bool {
        let Some(listener) = self.next() else {
            return true;
        };
        let accepted = listener.filter(self, address);
        self.index -= 1;
        accepted
    }

    fn on_success(&mut self) {
        if let Some(listener) = self.next() {
            listener.on_success(self);
            self.index -= 1;
        }
    }

    fn on_reply(&mut self, records: Vec<Record>) {
        self.answer = Some(records);
    }
}
