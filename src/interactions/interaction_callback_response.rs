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

use crate::entities::message::Message;
use std::net::SocketAddr;

/// The response to a query, with the addresses it was received on and sent from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InteractionCallbackResponse {
    message: Message,
    local_address: SocketAddr,
    remote_address: Option<SocketAddr>,
}

impl InteractionCallbackResponse {
    /// Creates a response from its message, the local address and the remote address.
    pub fn new(
        message: Message,
        local_address: SocketAddr,
        remote_address: Option<SocketAddr>,
    ) -> Self {
        Self {
            message,
            local_address,
            remote_address,
        }
    }

    /// The message of this response.
    pub fn message(&self) -> &Message {
        &self.message
    }

    /// Consumes this response, returning its message.
    pub fn into_message(self) -> Message {
        self.message
    }

    /// The local address this response was received on.
    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    /// The address of the origin that sent this response, or `None` if it is not known.
    pub fn remote_address(&self) -> Option<SocketAddr> {
        self.remote_address
    }
}
