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

use crate::entities::message::Question;
use crate::hooks::connection_listener::ConnectionListener;
use std::sync::Arc;

/// Provides the [`ConnectionListener`]s that should be used for a question.
pub trait ListenerProxy: Send + Sync {
    /// The listeners for the provided question, in the order they are called.
    fn provide(&self, question: &Question) -> Vec<Arc<dyn ConnectionListener>>;
}

impl<F> ListenerProxy for F
where
    F: Fn(&Question) -> Vec<Arc<dyn ConnectionListener>> + Send + Sync,
{
    fn provide(&self, question: &Question) -> Vec<Arc<dyn ConnectionListener>> {
        self(question)
    }
}

impl ListenerProxy for () {
    fn provide(&self, _: &Question) -> Vec<Arc<dyn ConnectionListener>> {
        Vec::new()
    }
}
