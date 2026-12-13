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

pub(crate) mod address;
pub(crate) mod buffer;
pub(crate) mod cache;
pub(crate) mod config;
pub(crate) mod inet_socket_address;
pub(crate) mod lock;
pub(crate) mod lookups;
pub(crate) mod misc_util;
pub(crate) mod name;
pub(crate) mod socket_policy;
pub(crate) mod task;
#[cfg(test)]
pub(crate) mod testing;
