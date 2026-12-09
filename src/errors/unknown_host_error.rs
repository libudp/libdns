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

use crate::entities::response_code::ResponseCode;
use std::error::Error;
use std::fmt;
use std::io;

/// Indicates that the IP address of a host could not be determined.
#[derive(Debug)]
pub struct UnknownHostError {
    message: String,
    code: Option<ResponseCode>,
    cause: Option<Box<dyn Error + Send + Sync>>,
}

impl UnknownHostError {
    /// Creates an [`UnknownHostError`] with the provided message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: None,
            cause: None,
        }
    }

    /// Creates an [`UnknownHostError`] with the provided message and cause.
    pub fn with_cause(
        message: impl Into<String>,
        cause: impl Into<Box<dyn Error + Send + Sync>>,
    ) -> Self {
        Self {
            message: message.into(),
            code: None,
            cause: Some(cause.into()),
        }
    }

    pub(crate) fn response(code: ResponseCode) -> Self {
        let message = match code {
            ResponseCode::SERVFAIL => "The DNS server encountered an internal error".to_owned(),
            ResponseCode::NXDOMAIN => "Unknown Domain".to_owned(),
            code => code.meaning().to_owned(),
        };
        Self {
            message,
            code: Some(code),
            cause: None,
        }
    }

    /// The [`ResponseCode`] of the response that caused this error, or `None` if it was not caused by a response.
    pub fn code(&self) -> Option<ResponseCode> {
        self.code
    }
}

impl fmt::Display for UnknownHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for UnknownHostError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_deref()
            .map(|cause| cause as &(dyn Error + 'static))
    }
}

pub(crate) fn create_error_response(code: ResponseCode) -> Option<io::Error> {
    let kind = match code {
        ResponseCode::NOERROR => return None,
        ResponseCode::NXDOMAIN => io::ErrorKind::NotFound,
        ResponseCode::NOTIMP | ResponseCode::REFUSED => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::Other,
    };
    Some(io::Error::new(kind, UnknownHostError::response(code)))
}

#[cfg(test)]
pub(crate) fn has_cause(error: &(dyn Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(io_error) = error.downcast_ref::<io::Error>() {
            match io_error.get_ref() {
                Some(inner) if inner.is::<UnknownHostError>() => {
                    current = Some(inner);
                    continue;
                }
                _ => return true,
            }
        }
        current = error.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_failures() {
        let transport = || io::Error::from(io::ErrorKind::ConnectionReset);
        let timeout = || io::Error::from(io::ErrorKind::TimedOut);
        let response = || create_error_response(ResponseCode::NXDOMAIN).unwrap();
        let cases: [(Box<dyn Error + Send + Sync>, bool); 5] = [
            (Box::new(transport()), true),
            (Box::new(timeout()), true),
            (Box::new(response()), false),
            (Box::new(UnknownHostError::new("no such host")), false),
            (
                Box::new(io::Error::other(UnknownHostError::new("no such host"))),
                false,
            ),
        ];
        for (cause, transport) in cases {
            let failure = io::Error::new(
                io::ErrorKind::NotFound,
                UnknownHostError::with_cause("unknown", cause),
            );
            assert_eq!(has_cause(&failure), transport);
        }
        assert!(!has_cause(&io::Error::new(
            io::ErrorKind::NotFound,
            UnknownHostError::new("unknown")
        )));
        assert!(has_cause(&io::Error::from(io::ErrorKind::TimedOut)));
    }

    #[test]
    fn from_response() {
        let cases = [
            (ResponseCode::NOERROR, None),
            (ResponseCode::FORMERR, Some(io::ErrorKind::Other)),
            (ResponseCode::SERVFAIL, Some(io::ErrorKind::Other)),
            (ResponseCode::NXDOMAIN, Some(io::ErrorKind::NotFound)),
            (ResponseCode::NOTIMP, Some(io::ErrorKind::Unsupported)),
            (ResponseCode::REFUSED, Some(io::ErrorKind::Unsupported)),
            (ResponseCode::NOTAUTH, Some(io::ErrorKind::Other)),
            (ResponseCode::from_code(3841), Some(io::ErrorKind::Other)),
        ];
        for (code, kind) in cases {
            let error = create_error_response(code);
            assert_eq!(error.as_ref().map(io::Error::kind), kind, "{code}");
            if let Some(error) = error {
                let unknown_host = error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<UnknownHostError>());
                assert_eq!(unknown_host.and_then(UnknownHostError::code), Some(code));
                assert!(!has_cause(&error));
            }
        }
    }
}
