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

use std::net::IpAddr;
use std::sync::Mutex;

pub(crate) fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Keeps every value it captures, in order, from any thread.
pub(crate) struct ArgumentCaptor<T>(Mutex<Vec<T>>);

impl<T: Clone> ArgumentCaptor<T> {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    pub(crate) fn capture(&self, value: T) {
        self.0.lock().unwrap().push(value);
    }

    pub(crate) fn all_values(&self) -> Vec<T> {
        self.0.lock().unwrap().clone()
    }
}
