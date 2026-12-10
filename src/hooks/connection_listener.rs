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
use crate::entities::response_code::ResponseCode;
use crate::hooks::work::Work;
use std::io;
use std::net::{IpAddr, SocketAddr};

/// Used to monitor the queries of a lookup.
///
/// The listeners of a query are called one after the other. Every method gets the [`Work`] of the query and has to
/// call the same method on it, otherwise the listeners after this one will not be called.
pub trait ConnectionListener: Send + Sync {
    /// Called before a query is sent. The question can be modified here.
    ///
    /// Use [`Work::on_reply`] to respond without sending the query.
    fn write(&self, work: &mut dyn Work, question: &mut Question) {
        work.write(question);
    }

    /// Called when a response was received. The message can be modified here.
    fn read(&self, work: &mut dyn Work, message: &mut Message) {
        work.read(message);
    }

    /// Called once the query was written to the socket of the provided address, or failed to be written.
    fn on_request(&self, work: &mut dyn Work, address: SocketAddr, result: Result<(), &io::Error>) {
        work.on_request(address, result);
    }

    /// Called when the query is not needed anymore, with the amount of queries that the lookup may still send.
    fn on_cancelled(&self, work: &mut dyn Work, remaining: Option<usize>) {
        work.on_cancelled(remaining);
    }

    /// Called when the response has the records of the lookup.
    fn on_success(&self, work: &mut dyn Work) {
        work.on_success();
    }

    /// Called when the query failed.
    fn on_failure(&self, work: &mut dyn Work, cause: &io::Error) {
        work.on_failure(cause);
    }

    /// Decide whether the specified address should be part of the result.
    fn filter(&self, work: &mut dyn Work, address: IpAddr) -> bool {
        work.filter(address)
    }

    /// Called when the response has an error code.
    fn on_error_response(&self, work: &mut dyn Work, code: ResponseCode) {
        work.on_error_response(code);
    }

    /// Called when the response refers to other origins, which are asked next.
    fn on_channel_update_parent(&self, work: &mut dyn Work, addresses: &[InetSocketAddress]) {
        work.on_channel_update_parent(addresses);
    }

    /// Called when the name is an alias and the lookup continues with the provided question.
    fn on_update_global_name(&self, work: &mut dyn Work, question: &Question) {
        work.on_update_global_name(question);
    }
}
