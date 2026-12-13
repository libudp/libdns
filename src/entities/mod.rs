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

//! The entities of a DNS message, and utilities for names and addresses.

mod class_code;
mod inet_socket_address;
mod message;
mod record;
mod record_type;
mod response_code;

pub use crate::utils::address::{is_localhost, is_unsafe, to_arpa};
pub use crate::utils::misc_util::{is_valid_hostname, to_ascii_hostname};
pub use class_code::ClassCode;
pub use inet_socket_address::InetSocketAddress;
pub use message::{Message, Question};
pub use record::{Extension, RData, Record};
pub use record_type::RecordType;
pub use response_code::ResponseCode;
