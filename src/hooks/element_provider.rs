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

use crate::utils::lookups::lookup_policy::LookupPolicy;
use std::net::IpAddr;

/// Used to resolve a host without sending a query, for example from a hosts file.
pub trait ElementProvider: Send + Sync {
    /// The first address matching the given name, or `None` if there is none.
    fn element_by_name(&self, name: &str, policy: LookupPolicy) -> Option<IpAddr>;

    /// Creates a list of all addresses matching the given name.
    fn elements_by_name(&self, name: &str, policy: LookupPolicy) -> Vec<IpAddr> {
        self.element_by_name(name, policy).into_iter().collect()
    }
}
