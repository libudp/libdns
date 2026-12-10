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
use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
use crate::interactions::request::{Client, Transport};
use log::{debug, warn};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

pub(crate) struct SocketHandler {
    client: Arc<dyn Client>,
}

impl SocketHandler {
    pub(crate) fn new(client: Arc<dyn Client>) -> Self {
        Self { client }
    }

    pub(crate) fn handle_datagram(
        &self,
        datagram: &[u8],
        local_address: SocketAddr,
        remote_address: SocketAddr,
    ) {
        match Message::decode(datagram, true) {
            Ok(content) => {
                self.handle_response(InteractionCallbackResponse::new(
                    content,
                    local_address,
                    Some(remote_address),
                ));
            }
            Err(error) => self.handle_error(&error),
        }
    }

    pub(crate) fn handle_response(&self, response: InteractionCallbackResponse) {
        let id = response.message().xid;
        let Some(remote_address) = response.remote_address() else {
            debug!("Received a UDP packet with id {id} from an unknown server");
            return;
        };
        match self.client.manager().request(remote_address, id) {
            None => debug!("Received a UDP packet with an unknown id {id} from {remote_address}"),
            Some(request) if request.is_done() => debug!(
                "Received a UDP packet with id {id} from {remote_address} for a query that already timed out or was cancelled"
            ),
            Some(request) => {
                debug!(
                    "Received a UDP packet with id {id} from {remote_address}: {:?}",
                    response.message()
                );
                request.handle_response(response, Transport::Udp);
            }
        }
    }

    pub(crate) fn handle_error(&self, error: &io::Error) {
        let malformed = matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidInput
        );
        if malformed {
            debug!("Failed to parse UDP packet: {error}");
        } else {
            warn!("Encountered exception trying to handle UDP packet: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interactions::request::tests::{Fixture, response, server, truncated};
    use log::{Level, LevelFilter, Log, Metadata, Record};
    use std::sync::{Mutex, Once};

    struct Capture(Mutex<Vec<(Level, String)>>);

    impl Log for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &Record<'_>) {
            self.0
                .lock()
                .unwrap()
                .push((record.level(), record.args().to_string()));
        }

        fn flush(&self) {}
    }

    static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));

    fn init_logger() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            log::set_logger(&CAPTURE).unwrap();
            log::set_max_level(LevelFilter::Trace);
        });
    }

    fn levels(marker: &str) -> Vec<Level> {
        let records = CAPTURE.0.lock().unwrap();
        records
            .iter()
            .filter(|(_, message)| message.contains(marker))
            .map(|(level, _)| *level)
            .collect()
    }

    fn handler(fixture: &Fixture) -> SocketHandler {
        init_logger();
        SocketHandler::new(fixture.client.clone())
    }

    mod responses {
        use super::*;

        #[test]
        fn hands_response_to_query() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();

            handler(&fixture).handle_response(response(id, "example.com.", None));

            assert!(request.is_done());
            assert_eq!(fixture.result.get().unwrap().message().xid, id);
        }

        #[test]
        fn hands_datagram_to_query() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let mut buffer = bytes::BytesMut::new();
            response(id, "example.com.", None)
                .message()
                .encode(&mut buffer)
                .unwrap();

            handler(&fixture).handle_datagram(
                &buffer,
                "192.0.2.10:40000".parse().unwrap(),
                server(),
            );

            assert!(request.is_done());
            let received = fixture.result.get().unwrap();
            assert_eq!(received.message().xid, id);
            assert_eq!(received.remote_address(), Some(server()));
            assert_eq!(
                received.local_address(),
                "192.0.2.10:40000".parse().unwrap()
            );
        }

        #[test]
        fn tells_query_of_truncation() {
            let fixture = Fixture::with_tcp(|_, _| {});
            let (_, id) = fixture.execute();

            handler(&fixture).handle_response(truncated(id));

            assert_eq!(fixture.client.connects.lock().unwrap().len(), 1);
            assert!(!fixture.result.is_done());
        }

        #[test]
        fn unknown_server() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let content = response(id, "example.com.", None).into_message();
            let other = "203.0.113.53:53".parse().unwrap();
            let handler = handler(&fixture);

            handler.handle_response(InteractionCallbackResponse::new(
                content.clone(),
                server(),
                Some(other),
            ));
            handler.handle_response(InteractionCallbackResponse::new(content, server(), None));

            assert!(!request.is_done());
        }

        #[test]
        fn drops_response_of_done_query() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            fixture.result.cancel();

            handler(&fixture).handle_response(response(id, "example.com.", None));

            assert!(request.is_done());
            assert!(fixture.result.get().is_err());
        }

        #[test]
        fn hands_over_ipv6_response() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let content = response(id, "example.com.", None).into_message();
            let mirror = "[::192.0.2.1]:53".parse().unwrap();

            handler(&fixture).handle_response(InteractionCallbackResponse::new(
                content,
                server(),
                Some(mirror),
            ));

            assert!(request.is_done());
        }
    }

    mod errors {
        use super::*;

        #[test]
        fn malformed_packet_is_debug() {
            let fixture = Fixture::new();
            let handler = handler(&fixture);
            for kind in [
                io::ErrorKind::InvalidData,
                io::ErrorKind::UnexpectedEof,
                io::ErrorKind::InvalidInput,
            ] {
                handler.handle_error(&io::Error::new(kind, "malformed-marker"));
            }
            assert_eq!(levels("malformed-marker"), [Level::Debug; 3]);
        }

        #[test]
        fn reports_another_error_as_warning() {
            let fixture = Fixture::new();
            handler(&fixture).handle_error(&io::Error::other("failure-marker"));
            assert_eq!(levels("failure-marker"), [Level::Warn]);
        }
    }
}
