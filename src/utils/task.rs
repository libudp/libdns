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

use crate::interactions::request::Client;
use crate::utils::lock::lock;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};

const IDLE: u8 = 0;
const QUEUED: u8 = 1;
const RUNNING: u8 = 2;
const NOTIFIED: u8 = 3;
const DONE: u8 = 4;

type Work = Pin<Box<dyn Future<Output = ()> + Send>>;

pub(crate) fn run_async(
    client: &Arc<dyn Client>,
    future: impl Future<Output = ()> + Send + 'static,
) {
    let task = Arc::new(Task {
        work: Mutex::new(Some(Box::pin(future))),
        state: AtomicU8::new(IDLE),
        client: Arc::clone(client),
    });
    task.wake();
}

struct Task {
    work: Mutex<Option<Work>>,
    state: AtomicU8,
    client: Arc<dyn Client>,
}

impl Task {
    fn wake(self: &Arc<Self>) {
        loop {
            let (from, to) = match self.state.load(Ordering::SeqCst) {
                IDLE => (IDLE, QUEUED),
                RUNNING => (RUNNING, NOTIFIED),
                _ => return,
            };
            let result = self
                .state
                .compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst);
            if result.is_ok() {
                if to == QUEUED {
                    let task = Arc::clone(self);
                    self.client.execute(Box::new(move || task.run()));
                }
                return;
            }
        }
    }

    fn run(self: &Arc<Self>) {
        self.state.store(RUNNING, Ordering::SeqCst);
        let waker = Waker::from(Arc::clone(self));
        let mut context = Context::from_waker(&waker);
        let mut work = lock(&self.work);
        loop {
            let Some(future) = work.as_mut() else { return };
            if future.as_mut().poll(&mut context).is_ready() {
                *work = None;
                self.state.store(DONE, Ordering::SeqCst);
                return;
            }
            let result =
                self.state
                    .compare_exchange(RUNNING, IDLE, Ordering::SeqCst, Ordering::SeqCst);
            if result.is_ok() {
                return;
            }
            self.state.store(RUNNING, Ordering::SeqCst);
        }
    }
}

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        Task::wake(&self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interactions::request::tests::Fixture;
    use libudp::utils::concurrent::CompletableFuture;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn resumes_when_woken() {
        let fixture = Fixture::new();
        let client: Arc<dyn Client> = fixture.client.clone();
        let (gate, steps) = (CompletableFuture::new(), Arc::new(AtomicUsize::new(0)));

        let (waiting, counted) = (gate.clone(), Arc::clone(&steps));
        run_async(&client, async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let value: i32 = waiting.await.unwrap();
            counted.fetch_add(value as usize, Ordering::SeqCst);
        });

        assert_eq!(steps.load(Ordering::SeqCst), 1);
        gate.complete(10);
        assert_eq!(steps.load(Ordering::SeqCst), 11);
    }

    #[test]
    fn repolls_if_woken_while_running() {
        let fixture = Fixture::new();
        let client: Arc<dyn Client> = fixture.client.clone();
        let (first, second) = (CompletableFuture::new(), CompletableFuture::<i32>::new());
        let done = Arc::new(AtomicUsize::new(0));

        let (a, b, finished) = (first.clone(), second.clone(), Arc::clone(&done));
        run_async(&client, async move {
            b.complete(1);
            let _: i32 = a.await.unwrap();
            finished.fetch_add(1, Ordering::SeqCst);
        });
        first.complete(5);

        assert_eq!(done.load(Ordering::SeqCst), 1);
    }
}
