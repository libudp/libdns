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

//! This open source library is a series of utilities for libudp to assist with DNS
//!
//! You can use [`DefaultOriginManagerBuilder`] to create an [`OriginManager`] instance.
//! Each [`OriginManager`] instance resolves the names of hosts into addresses and retrieves the records of a
//! [question](dns::Question).

mod default_origin_manager_builder;
mod entities;
mod errors;
mod handle;
mod hooks;
mod interactions;
mod managers;
mod origin_manager;
mod requests;
mod utils;

pub use default_origin_manager_builder::DefaultOriginManagerBuilder;
pub use entities::inet_socket_address::InetSocketAddress;
pub use errors::unknown_host_error::UnknownHostError;
pub use hooks::connection_listener::ConnectionListener;
pub use hooks::default_element_provider::DefaultElementProvider;
pub use hooks::element_provider::ElementProvider;
pub use hooks::listener_proxy::ListenerProxy;
pub use hooks::origin_provider::{DefaultOriginProvider, OriginOrder, OriginProvider};
pub use hooks::work::Work;
pub use interactions::interaction_callback_response::InteractionCallbackResponse;
pub use origin_manager::OriginManager;
pub use requests::lookup_action::{AddressLookupAction, LookupAction, RecordLookupAction};
pub use utils::cache::address_cache_view::{AddressCacheView, CacheNode};
pub use utils::cache::global_cache_view::GlobalCacheView;
pub use utils::cache::origin_cache_view::OriginCacheView;
pub use utils::config::lookup_config::LookupConfig;
pub use utils::lookups::lookup_policy::LookupPolicy;
pub use utils::socket_policy::SocketPolicy;

/// The entities of a DNS message, and utilities for names and addresses.
pub mod dns {
    pub use crate::entities::class_code::ClassCode;
    pub use crate::entities::message::{Message, Question};
    pub use crate::entities::record::{Extension, RData, Record};
    pub use crate::entities::record_type::RecordType;
    pub use crate::entities::response_code::ResponseCode;
    pub use crate::utils::address::{is_localhost, is_unsafe, to_arpa};
    pub use crate::utils::misc_util::{is_valid_hostname, to_ascii_hostname};
}
