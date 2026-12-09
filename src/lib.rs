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

//! This open source library is a series of utilities for libudp to assist with DNS
//!
//! The [`dns`] module encodes and decodes the messages of the DNS protocol.

mod entities;
mod utils;

/// The entities of a DNS message, and utilities for names and addresses.
pub mod dns {
    pub use crate::entities::class_code::ClassCode;
    pub use crate::entities::message::{Message, Question};
    pub use crate::entities::record::{Extension, RData, Record};
    pub use crate::entities::record_type::RecordType;
    pub use crate::entities::response_code::ResponseCode;
    pub use crate::utils::address::{is_unsafe, to_arpa};
    pub use crate::utils::misc_util::is_valid_hostname;
}
