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

use crate::entities::record::Record;
use libudp::requests::sockactions::SocketAction;
use libudp::utils::concurrent::{self, CompletableFuture};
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

    fn queue<S, F>(self, success: S, failure: F) -> io::Result<()>
    where
        S: FnOnce(T) + 'static,
        F: FnOnce(io::Error) + 'static,
    {
        concurrent::enqueue(async move {
            match self.future.await {
                Ok(value) => success(value),
                Err(error) => failure(error),
            }
        })
    }

    fn submit(self) -> impl Future<Output = io::Result<T>> {
        self.future
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libudp::utils::concurrent::ScheduledThreadPoolExecutor;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn queue() {
        let (sender, receiver) = mpsc::channel();
        let pool = ScheduledThreadPoolExecutor::new(1, 64).unwrap();
        let future = CompletableFuture::new();
        pool.provide()
            .execute({
                let future = future.clone();
                move || {
                    let callback = sender.clone();
                    LookupAction::new(future)
                        .queue(
                            move |value| callback.send(value).unwrap(),
                            |error| panic!("{error}"),
                        )
                        .unwrap();
                    sender.send(0).unwrap();
                }
            })
            .unwrap();
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
        thread::spawn(move || future.complete(1));
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
    }

    #[test]
    fn queue_blocking() {
        let data = Rc::new(Cell::new(0));
        let callback = Rc::clone(&data);
        LookupAction::new(CompletableFuture::completed_future(1))
            .queue(move |value| callback.set(value), |error| panic!("{error}"))
            .unwrap();
        assert_eq!(data.get(), 1);
    }
}
