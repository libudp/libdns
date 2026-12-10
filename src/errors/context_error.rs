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

use std::error::Error;
use std::fmt;
use std::io;
use std::sync::Arc;

#[derive(Debug)]
pub(crate) struct ContextError {
    message: String,
    source: Option<Arc<io::Error>>,
}

impl ContextError {
    pub(crate) fn new(message: impl Into<String>, source: Option<io::Error>) -> Self {
        Self {
            message: message.into(),
            source: source.map(Arc::new),
        }
    }

    pub(crate) fn shared(source: Arc<io::Error>) -> Self {
        Self {
            message: source.to_string(),
            source: Some(source),
        }
    }
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for ContextError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn Error + 'static))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_and_source() {
        let error = ContextError::new("Failed to send", Some(io::ErrorKind::TimedOut.into()));
        assert!(error.source().unwrap().is::<io::Error>());
        assert!(ContextError::new("No cause", None).source().is_none());
    }
}
