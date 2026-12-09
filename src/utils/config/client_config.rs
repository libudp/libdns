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

use crate::utils::lookups::lookup_policy::LookupPolicy;
use crate::utils::socket_policy::SocketPolicy;
use std::time::Duration;

/// The time for which a failed lookup that is not a negative answer is cached, RFC 9520, section 3.2.
pub(crate) const DEFAULT_FAILURE_EXPIRY: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionConfig {
    pub(crate) default_timeout: Option<Duration>,
    pub(crate) deep_lookup_enabled: bool,
    pub(crate) lookup_policy: LookupPolicy,
    pub(crate) search: Vec<String>,
    pub(crate) ndots: u32,
    pub(crate) merge_limit: usize,
    pub(crate) max_query_count: Option<usize>,
    pub(crate) early_enabled: bool,
    pub(crate) attempts: u32,
    pub(crate) failure_expiry: Duration,
}

impl SessionConfig {
    pub(crate) fn timeout(&self) -> Option<Duration> {
        self.default_timeout.filter(|timeout| !timeout.is_zero())
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            default_timeout: None,
            deep_lookup_enabled: true,
            lookup_policy: LookupPolicy::detect(),
            search: Vec::new(),
            ndots: 1,
            merge_limit: 0,
            max_query_count: Some(16),
            early_enabled: false,
            attempts: 2,
            failure_expiry: DEFAULT_FAILURE_EXPIRY,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SocketConfig {
    pub(crate) retry_on_timeout: bool,
    pub(crate) max_buffer_size: u16,
    pub(crate) extension_enabled: bool,
    pub(crate) casing_checks_enabled: bool,
    pub(crate) socket_policy: SocketPolicy,
}

impl Default for SocketConfig {
    fn default() -> Self {
        Self {
            socket_policy: SocketPolicy::All,
            retry_on_timeout: false,
            max_buffer_size: 4096,
            extension_enabled: true,
            casing_checks_enabled: false,
        }
    }
}
