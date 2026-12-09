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

use crate::entities::record::Record;
use libudp::requests::sockactions::SocketAction;
use libudp::utils::concurrent::CompletableFuture;
use std::future::Future;
use std::io;
use std::net::IpAddr;

/// [`LookupAction`] for the addresses of a host.
pub type AddressLookupAction = LookupAction<Vec<IpAddr>>;

/// [`LookupAction`] for the records of a question.
pub type RecordLookupAction = LookupAction<Vec<Record>>;

/// A [`SocketAction`] representing a lookup.
///
/// The lookup is started when the action is created. It does not wait for a follow-up method such as
/// [`complete`](SocketAction::complete) or [`queue`](SocketAction::queue).
pub struct LookupAction<T> {
    future: CompletableFuture<T>,
}

impl<T> LookupAction<T> {
    pub(crate) fn new(future: CompletableFuture<T>) -> Self {
        Self { future }
    }

    /// Whether this lookup has completed, no matter how it ended.
    pub fn is_done(&self) -> bool {
        self.future.is_done()
    }

    /// Cancels this lookup and its pending queries. Returns `false` if it is complete already.
    pub fn cancel(&self) -> bool {
        self.future.cancel()
    }

    pub(crate) fn into_future(self) -> CompletableFuture<T> {
        self.future
    }
}

impl<T: Send + 'static> SocketAction<T> for LookupAction<T> {
    fn complete(self) -> io::Result<T> {
        self.future.get()
    }

    fn submit(self) -> impl Future<Output = io::Result<T>> {
        self.future
    }
}
