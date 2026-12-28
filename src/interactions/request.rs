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

use crate::entities::{Extension, Message, Question, Record, RecordType, ResponseCode};
use crate::errors::context_error::ContextError;
use crate::hooks::work::{Chain, Work, WorkTask};
use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
use crate::managers::connection_manager::{CLIENT_COOKIE_LENGTH, ConnectionManager, Origin};
use crate::utils::config::client_config::SessionConfig;
use crate::utils::config::client_config::SocketConfig;
use bytes::Bytes;
use libudp::utils::concurrent::{CompletableFuture, Outcome};
use log::{debug, warn};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const IDENTIFY_BACKOFF: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketType {
    Datagram,
    Stream,
}

impl fmt::Display for SocketType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Datagram => "UDP",
            Self::Stream => "TCP",
        })
    }
}

pub(crate) trait Channel: Send + Sync {
    fn socket_type(&self) -> SocketType;

    /// Writes the message with the provided id in place of its own.
    fn write(&self, address: SocketAddr, id: u16, message: &Message) -> io::Result<()>;

    fn schedule(&self, delay: Duration, task: Box<dyn FnOnce() + Send>);

    fn attach(&self, request: Arc<Request>);

    fn close(&self);

    /// Whether the provided local address is the one of this channel, channels without one accept any.
    fn is_local(&self, _address: SocketAddr) -> bool {
        true
    }

    /// Whether the channel can send to the provided address, a socket of IPv4 can not reach a server of IPv6.
    fn is_reachable(&self, _address: SocketAddr) -> bool {
        true
    }

    /// The server of a connection that is still open.
    fn connected_to(&self) -> Option<SocketAddr> {
        None
    }
}

fn is_root(name: &str) -> bool {
    name.is_empty() || name == "."
}

pub(crate) trait Client: Send + Sync {
    fn manager(&self) -> &ConnectionManager;

    fn session_config(&self) -> &SessionConfig;

    fn socket_config(&self) -> &SocketConfig;

    fn channel(&self) -> io::Result<Arc<dyn Channel>>;

    fn release(&self, _channel: &Arc<dyn Channel>) {}

    /// Releases a TCP channel whose query is done, it may be kept open to be used again.
    fn release_connection(&self, channel: Arc<dyn Channel>) {
        channel.close();
    }

    fn execute(&self, task: Box<dyn FnOnce() + Send>);

    fn is_tcp_enabled(&self) -> bool;

    fn connect(&self, address: SocketAddr, on_connected: OnConnected);
}

pub(crate) type OnConnected = Box<dyn FnOnce(Connected) + Send>;

/// The channel of a new connection, or the error of the connection.
type Connected = io::Result<Arc<dyn Channel>>;

type Fallback = Box<dyn FnOnce(io::Error) + Send>;

pub(crate) struct Request {
    client: Arc<dyn Client>,
    channel: Arc<dyn Channel>,
    address: SocketAddr,
    /// The message to send, built once, its id is set when it is written.
    message: Message,
    result: CompletableFuture<InteractionCallbackResponse>,
    listener: Chain,
    origin: Origin,
    payload_size: Option<u16>,
    cookie: Option<Bytes>,
    is_retry: bool,
    tcp_retry_started: AtomicBool,
    id: OnceLock<u16>,
}

impl Request {
    pub(crate) fn new(
        client: Arc<dyn Client>,
        channel: Arc<dyn Channel>,
        address: SocketAddr,
        question: Question,
        additional_records: Vec<Record>,
        result: CompletableFuture<InteractionCallbackResponse>,
        listener: Chain,
    ) -> Arc<Self> {
        Self::create(
            client,
            channel,
            address,
            question,
            additional_records,
            result,
            listener,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        client: Arc<dyn Client>,
        channel: Arc<dyn Channel>,
        address: SocketAddr,
        question: Question,
        additional_records: Vec<Record>,
        result: CompletableFuture<InteractionCallbackResponse>,
        listener: Chain,
        is_retry: bool,
    ) -> Arc<Self> {
        let origin = client.manager().origin(address);
        let payload_size =
            Self::payload_size(client.as_ref(), channel.as_ref(), &additional_records)
                .filter(|_| !client.manager().is_extension_refused(&origin));
        let cookie = payload_size.map(|_| client.manager().cookie(&origin));
        let mut additional = additional_records;
        if let (Some(size), Some(cookie)) = (payload_size, &cookie) {
            additional.push(Record::opt(
                size,
                0,
                0,
                0,
                vec![Extension::cookie(cookie.clone())],
            ));
        }
        let message = Message {
            deep_lookup: client.session_config().deep_lookup_enabled,
            questions: vec![question],
            additional,
            ..Message::default()
        };
        Arc::new(Self {
            client,
            channel,
            address,
            message,
            result,
            listener,
            origin,
            payload_size,
            cookie,
            is_retry,
            tcp_retry_started: AtomicBool::new(false),
            id: OnceLock::new(),
        })
    }

    fn payload_size(
        client: &dyn Client,
        channel: &dyn Channel,
        additional_records: &[Record],
    ) -> Option<u16> {
        let config = client.socket_config();
        let size = if channel.socket_type() == SocketType::Stream || !config.extension_enabled {
            0
        } else {
            config.max_buffer_size
        };
        // Only add the extra OPT record if there is not already one. This is required as only one is allowed
        // - https://datatracker.ietf.org/doc/html/rfc6891#section-6.1.1
        //
        // We may want to remove this in the future and let the user just specify the opt record in the query.
        let has_opt = additional_records
            .iter()
            .any(|record| record.rrtype == RecordType::Opt);
        (size > 0 && !has_opt).then_some(size)
    }

    fn question(&self) -> &Question {
        &self.message.questions[0]
    }

    /// The additional records of the message, without the OPT record added for the server.
    fn additional_records(&self) -> &[Record] {
        let added = usize::from(self.payload_size.is_some());
        &self.message.additional[..self.message.additional.len() - added]
    }

    pub(crate) fn is_done(&self) -> bool {
        self.result.is_done()
    }

    fn remove_request(self: &Arc<Self>) {
        if let Some(&id) = self.id.get() {
            self.client.manager().remove_request(self.address, id, self);
        }
    }

    pub(crate) fn handle_response(
        self: &Arc<Self>,
        response: InteractionCallbackResponse,
        channel_type: SocketType,
    ) {
        // A response that does not answer this query must not even start a TCP connection.
        if !self.is_expected(&response, channel_type) {
            return;
        }
        // Check if the response was truncated and a fallback to TCP is possible.
        let truncated = channel_type == SocketType::Datagram && response.message().truncated;
        if truncated && self.can_reconnect() {
            let this = Arc::clone(self);
            self.reconnect(Box::new(move |_| {
                this.complete(response, SocketType::Datagram)
            }));
            return;
        }
        self.complete(response, channel_type);
    }

    fn complete(self: &Arc<Self>, response: InteractionCallbackResponse, channel_type: SocketType) {
        let message = response.message();
        if self.cookie.is_some() {
            if let Some(received) = message.cookie_data() {
                self.client
                    .manager()
                    .set_cookie(&self.origin, received.clone());
            }
        }
        // A server that does not understand the OPT record is asked without it, RFC 6891, section 7.
        let unsupported = channel_type == SocketType::Datagram
            && matches!(message.rcode, ResponseCode::Formerr | ResponseCode::Notimp)
            && message.opt().is_none();
        if self.payload_size.is_some() && unsupported {
            debug!(
                "{} does not support EDNS. Attempting to ask again without it",
                self.address
            );
            self.client.manager().refuse_extension(&self.origin);
            self.retry();
        } else if self.cookie.is_some() && message.rcode == ResponseCode::Badcookie {
            self.on_cookie_refused(channel_type);
        } else {
            self.result.complete(response);
        }
    }

    fn is_expected(
        &self,
        response: &InteractionCallbackResponse,
        channel_type: SocketType,
    ) -> bool {
        let message = response.message();
        let questions = &message.questions;
        let mut options = message
            .additional
            .iter()
            .filter(|record| record.rrtype == RecordType::Opt);
        let invalid_opt =
            options.next().is_some_and(|opt| !is_root(&opt.name)) || options.next().is_some();
        if questions.len() != 1 {
            warn!("Received response with invalid number of questions: {response:?}");
        } else if !self.is_question(&questions[0]) {
            warn!(
                "Received response for a question that is not currently expected. Expected: {:?}, Found: {response:?}",
                self.question()
            );
        } else if invalid_opt {
            // Only one OPT record of the root is allowed, RFC 6891, section 6.1.1.
            warn!(
                "Ignoring response from {} with an invalid OPT record",
                self.address
            );
        } else if !self.is_cookie_valid(message.cookie(), channel_type) {
            warn!(
                "Ignoring response from {} with a wrong cookie",
                self.address
            );
        } else if channel_type == SocketType::Datagram
            && (self.channel.socket_type() == SocketType::Stream
                || !self.channel.is_local(response.local_address()))
        {
            // The response has to arrive on the socket the query was sent from, RFC 5452, section 9.1.
            warn!("Ignoring response from {} on another socket", self.address);
        } else {
            return true;
        }
        false
    }

    fn is_question(&self, question: &Question) -> bool {
        let expected = self.question();
        expected.name.eq_ignore_ascii_case(&question.name)
            && expected.rrtype == question.rrtype
            && expected.rrclass == question.rrclass
            && (!self.client.socket_config().casing_checks_enabled
                || expected.name == question.name)
    }

    fn is_cookie_valid(&self, received: Option<&[u8]>, channel_type: SocketType) -> bool {
        let cookie = match &self.cookie {
            Some(cookie) => cookie,
            None => return true,
        };
        let Some(received) = received else {
            // A connection can not be spoofed like a datagram, so the cookie is not needed over TCP. A server
            // that stops sending cookies is trusted again after a few responses, RFC 7873, section 5.3.
            return channel_type == SocketType::Stream
                || cookie.len() == CLIENT_COOKIE_LENGTH
                || self.client.manager().miss_cookie(&self.origin);
        };
        // The length of a client cookie plus the length of a server cookie, RFC 7873, section 4.
        (16..=40).contains(&received.len())
            && received[..CLIENT_COOKIE_LENGTH] == cookie[..CLIENT_COOKIE_LENGTH]
    }

    fn on_cookie_refused(self: &Arc<Self>, channel_type: SocketType) {
        if !self.is_retry {
            self.retry();
            return;
        }
        let error = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Received BADCOOKIE response after retrying with the new cookie",
            )
        };
        // The query is asked over TCP after the second BADCOOKIE response, RFC 7873, section 5.3. A refusal that
        // led to a failed TCP retry already fails the query.
        if channel_type == SocketType::Datagram
            && self.can_reconnect()
            && !self.tcp_retry_started.load(Ordering::SeqCst)
        {
            let this = Arc::clone(self);
            self.reconnect(Box::new(move |_| {
                this.result.fail(error());
            }));
        } else {
            self.result.fail(error());
        }
    }

    /// Asks the query again with the current cookie and extension of the server.
    fn retry(&self) {
        Self::create(
            Arc::clone(&self.client),
            Arc::clone(&self.channel),
            self.address,
            self.question().clone(),
            self.additional_records().to_vec(),
            self.result.clone(),
            Arc::clone(&self.listener),
            true,
        )
        .execute();
    }

    pub(crate) fn execute(self: &Arc<Self>) {
        assert!(
            self.id.get().is_none(),
            "Cannot execute packet more than once"
        );
        let socket_type = self.channel.socket_type();
        let Some(id) = self
            .client
            .manager()
            .enqueue(Arc::clone(self), self.address)
        else {
            // We did exhaust the id space, fail the query
            let error = io::Error::other(format!(
                "Failed to get id for question {:?}",
                self.question()
            ));
            WorkTask::new(self.listener.clone()).on_request(self.address, Err(&error));
            self.on_failure(&format!("Failed to send {socket_type} packet"), Some(error));
            return;
        };
        self.id.set(id).ok();

        // Ensure we remove the id from the ConnectionManager once the query completes.
        let this = Arc::clone(self);
        self.result
            .when_complete(move |outcome| this.on_complete(outcome));

        debug!(
            "Sending {socket_type} packet with id {id} to {}: {:?}",
            self.address,
            self.question()
        );
        match self.channel.write(self.address, id, &self.message) {
            Ok(()) => {
                WorkTask::new(self.listener.clone()).on_request(self.address, Ok(()));
                self.schedule_timeout();
            }
            Err(error) => {
                WorkTask::new(self.listener.clone()).on_request(self.address, Err(&error));
                self.on_failure(&format!("Failed to send {socket_type} packet"), Some(error));
            }
        };
    }

    fn on_complete(self: &Arc<Self>, outcome: Outcome) {
        let timed_out = matches!(
            outcome,
            Outcome::Cancelled | Outcome::Failure(io::ErrorKind::TimedOut)
        );
        if timed_out {
            // This query was failed due a timeout or cancellation. Let's delay the removal of the id to reduce
            // the risk of reusing the same id again while the remote nameserver might send the response after
            // the timeout.
            let this = Arc::clone(self);
            self.channel
                .schedule(IDENTIFY_BACKOFF, Box::new(move || this.remove_request()));
        } else {
            // Remove the id from the manager as soon as the query completes. This may be because of success
            // or failure
            self.remove_request();
        }
    }

    fn schedule_timeout(self: &Arc<Self>) {
        // Schedule a query timeout task if necessary.
        if let Some(timeout) = self.client.session_config().timeout() {
            let this = Arc::clone(self);
            self.channel
                .schedule(timeout, Box::new(move || this.on_timeout()));
        }
    }

    fn on_timeout(self: &Arc<Self>) {
        // Received a response before the query times out.
        if self.result.is_done() {
            return;
        }
        // We did start a retry with TCP.
        if self.client.socket_config().retry_on_timeout && self.can_reconnect() {
            let this = Arc::clone(self);
            self.reconnect(Box::new(move |error| {
                this.result.fail(this.timeout_error(Some(error)));
            }));
            return;
        }
        // No retry via TCP.
        self.result.fail(self.timeout_error(None));
    }

    fn timeout_error(&self, suppressed: Option<io::Error>) -> io::Error {
        let millis = self
            .client
            .session_config()
            .default_timeout
            .map_or(0, |timeout| timeout.as_millis());
        // This was caused by a timeout so use a TimedOut error to allow the user to
        // handle it special (like retry the query).
        io::Error::new(
            io::ErrorKind::TimedOut,
            ContextError::new(
                format!("Packet has timed out after {millis} milliseconds"),
                suppressed,
            ),
        )
    }

    fn can_reconnect(&self) -> bool {
        self.client.is_tcp_enabled() && self.channel.socket_type() == SocketType::Datagram
    }

    fn reconnect(self: &Arc<Self>, fallback: Fallback) {
        // The query is asked again over TCP only once, the running retry completes the result.
        if self.tcp_retry_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = Arc::clone(self);
        self.client.connect(
            self.address,
            Box::new(move |connected| match connected {
                Ok(channel) => this.handle_reconnect(channel, fallback),
                Err(error) => {
                    // TCP fallback failed, just use the truncated response or error.
                    debug!(
                        "Encountered exception trying to fallback to TCP for id {:?} to {}: {error}",
                        this.id.get(),
                        this.address
                    );
                    fallback(error);
                }
            }),
        );
    }

    fn handle_reconnect(self: &Arc<Self>, tcp_channel: Arc<dyn Channel>, fallback: Fallback) {
        let tcp_result = CompletableFuture::new();
        let tcp_request = Self::new(
            Arc::clone(&self.client),
            Arc::clone(&tcp_channel),
            self.address,
            self.question().clone(),
            self.additional_records().to_vec(),
            tcp_result.clone(),
            Arc::clone(&self.listener),
        );
        tcp_channel.attach(Arc::clone(&tcp_request));

        let this = Arc::clone(self);
        let tcp_response = tcp_result.clone();
        tcp_result.when_complete(move |_| {
            match tcp_response.get() {
                Ok(response) => {
                    this.handle_response(response, SocketType::Stream);
                    // Only a connection without a pending response is used again.
                    this.client.release_connection(tcp_channel);
                }
                // TCP fallback failed, just use the truncated response or error.
                Err(error) => {
                    fallback(error);
                    tcp_channel.close();
                }
            }
        });
        tcp_request.execute();
    }

    pub(crate) fn on_failure(&self, message: &str, error: Option<io::Error>) -> bool {
        if self.result.is_done() {
            return false;
        }
        self.result
            .fail(io::Error::other(ContextError::new(message, error)))
    }

    pub(crate) fn handle_fallback_response(
        self: &Arc<Self>,
        response: InteractionCallbackResponse,
    ) {
        let id = response.message().xid;
        debug!(
            "Received a TCP packet with id {id} from {:?}: {response:?}",
            response.remote_address()
        );
        match self.client.manager().request(self.address, id) {
            Some(request) if request.is_done() => debug!(
                "Received a TCP packet with id {id} from {} for a query that already timed out or was cancelled",
                self.address
            ),
            Some(request) if Arc::ptr_eq(&request, self) => {
                self.handle_response(response, SocketType::Stream)
            }
            _ => {
                self.on_failure("Received TCP packet with unexpected id", None);
                debug!(
                    "Received a TCP packet with an unknown id {id} from {}",
                    self.address
                );
            }
        }
    }

    pub(crate) fn on_fallback_failure(&self, error: io::Error) {
        let detail = error.to_string();
        if self.on_failure("Failed to handle TCP fallback", Some(error)) {
            debug!(
                "Encountered exception trying to handle TCP packet with id {:?} from {}: {detail}",
                self.id.get(),
                self.address
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::entities::ClassCode;
    use crate::hooks::work::empty;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type Task = Box<dyn FnOnce() + Send>;

    type Requests = Vec<Arc<Request>>;

    pub(crate) struct FakeChannel {
        pub(crate) socket_type: SocketType,
        pub(crate) writes: Mutex<Vec<(SocketAddr, Message)>>,
        pub(crate) tasks: Mutex<Vec<(Duration, Task)>>,
        pub(crate) attached: Mutex<Requests>,
        pub(crate) closed: AtomicBool,
        pub(crate) failing: AtomicBool,
        pub(crate) ipv4_only: AtomicBool,
    }

    impl FakeChannel {
        pub(crate) fn new(socket_type: SocketType) -> Arc<Self> {
            Arc::new(Self {
                socket_type,
                writes: Mutex::new(Vec::new()),
                tasks: Mutex::new(Vec::new()),
                attached: Mutex::new(Vec::new()),
                closed: AtomicBool::new(false),
                failing: AtomicBool::new(false),
                ipv4_only: AtomicBool::new(false),
            })
        }

        pub(crate) fn written(&self) -> Vec<Message> {
            let writes = self.writes.lock().unwrap();
            writes.iter().map(|(_, message)| message.clone()).collect()
        }

        pub(crate) fn delays(&self) -> Vec<Duration> {
            let tasks = self.tasks.lock().unwrap();
            tasks.iter().map(|(delay, _)| *delay).collect()
        }

        pub(crate) fn run_tasks(&self) {
            let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
            for (_, task) in tasks {
                task();
            }
        }

        pub(crate) fn request(&self) -> Arc<Request> {
            self.attached.lock().unwrap()[0].clone()
        }
    }

    impl Channel for FakeChannel {
        fn socket_type(&self) -> SocketType {
            self.socket_type
        }

        fn write(&self, address: SocketAddr, id: u16, message: &Message) -> io::Result<()> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(io::Error::other("write failed"));
            }
            let message = Message {
                xid: id,
                ..message.clone()
            };
            self.writes.lock().unwrap().push((address, message));
            Ok(())
        }

        fn schedule(&self, delay: Duration, task: Task) {
            self.tasks.lock().unwrap().push((delay, task));
        }

        fn attach(&self, request: Arc<Request>) {
            self.attached.lock().unwrap().push(request);
        }

        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }

        fn is_reachable(&self, address: SocketAddr) -> bool {
            !self.ipv4_only.load(Ordering::SeqCst) || address.is_ipv4()
        }
    }

    pub(crate) struct FakeClient {
        pub(crate) manager: ConnectionManager,
        pub(crate) session: SessionConfig,
        pub(crate) socket: SocketConfig,
        pub(crate) tcp: bool,
        pub(crate) connects: Mutex<Vec<OnConnected>>,
        pub(crate) channel: Arc<FakeChannel>,
        pub(crate) released: AtomicUsize,
    }

    impl FakeClient {
        pub(crate) fn connected(&self, result: io::Result<Arc<FakeChannel>>) {
            let connect = self.connects.lock().unwrap().remove(0);
            connect(result.map(|channel| channel as Arc<dyn Channel>));
        }
    }

    impl Client for FakeClient {
        fn manager(&self) -> &ConnectionManager {
            &self.manager
        }

        fn session_config(&self) -> &SessionConfig {
            &self.session
        }

        fn socket_config(&self) -> &SocketConfig {
            &self.socket
        }

        fn channel(&self) -> io::Result<Arc<dyn Channel>> {
            Ok(self.channel.clone())
        }

        fn release(&self, _channel: &Arc<dyn Channel>) {
            self.released.fetch_add(1, Ordering::SeqCst);
        }

        fn execute(&self, task: Box<dyn FnOnce() + Send>) {
            task();
        }

        fn is_tcp_enabled(&self) -> bool {
            self.tcp
        }

        fn connect(&self, _address: SocketAddr, on_connected: OnConnected) {
            self.connects.lock().unwrap().push(on_connected);
        }
    }

    pub(crate) fn server() -> SocketAddr {
        "192.0.2.1:53".parse().unwrap()
    }

    pub(crate) fn question(name: &str) -> Question {
        Question {
            name: name.to_owned(),
            rrtype: RecordType::A,
            rrclass: ClassCode::In,
        }
    }

    pub(crate) struct Fixture {
        pub(crate) client: Arc<FakeClient>,
        pub(crate) channel: Arc<FakeChannel>,
        pub(crate) result: CompletableFuture<InteractionCallbackResponse>,
    }

    impl Fixture {
        pub(crate) fn new() -> Self {
            Self::configured(|_, _| {})
        }

        pub(crate) fn configured(
            configure: impl FnOnce(&mut SessionConfig, &mut SocketConfig),
        ) -> Self {
            let (mut session, mut socket) = (SessionConfig::default(), SocketConfig::default());
            configure(&mut session, &mut socket);
            let channel = FakeChannel::new(SocketType::Datagram);
            Self {
                client: Arc::new(FakeClient {
                    manager: ConnectionManager::new(),
                    session,
                    socket,
                    tcp: false,
                    connects: Mutex::new(Vec::new()),
                    channel: channel.clone(),
                    released: AtomicUsize::new(0),
                }),
                channel,
                result: CompletableFuture::new(),
            }
        }

        pub(crate) fn with_tcp(
            configure: impl FnOnce(&mut SessionConfig, &mut SocketConfig),
        ) -> Self {
            let mut fixture = Self::configured(configure);
            Arc::get_mut(&mut fixture.client).unwrap().tcp = true;
            fixture
        }

        pub(crate) fn request(&self, name: &str, additional_records: Vec<Record>) -> Arc<Request> {
            Request::new(
                self.client.clone(),
                self.channel.clone(),
                server(),
                question(name),
                additional_records,
                self.result.clone(),
                empty(),
            )
        }

        pub(crate) fn execute(&self) -> (Arc<Request>, u16) {
            let request = self.request("example.com.", Vec::new());
            request.execute();
            let id = self.channel.written().last().unwrap().xid;
            (request, id)
        }

        pub(crate) fn cookie(&self) -> Vec<u8> {
            let manager = &self.client.manager;
            manager.cookie(&manager.origin(server())).to_vec()
        }
    }

    pub(crate) fn response(
        id: u16,
        name: &str,
        cookie: Option<Vec<u8>>,
    ) -> InteractionCallbackResponse {
        let additional = cookie
            .map(|cookie| vec![Record::opt(0, 0, 0, 0, vec![Extension::cookie(cookie)])])
            .unwrap_or_default();
        let content = Message {
            xid: id,
            response: true,
            questions: vec![question(name)],
            additional,
            ..Message::default()
        };
        InteractionCallbackResponse::new(content, "192.0.2.9:4000".parse().unwrap(), Some(server()))
    }

    pub(crate) fn truncated(id: u16) -> InteractionCallbackResponse {
        let mut content = response(id, "example.com.", None).into_message();
        content.truncated = true;
        InteractionCallbackResponse::new(content, server(), Some(server()))
    }

    fn with_cookie(fixture: &Fixture) -> Vec<u8> {
        [fixture.cookie(), vec![7; 8]].concat()
    }

    mod sending {
        use super::*;

        #[test]
        fn cookie_query() {
            let fixture = Fixture::new();
            fixture.request("example.com.", Vec::new()).execute();

            let writes = fixture.channel.writes.lock().unwrap();
            let (address, message) = &writes[0];
            assert_eq!(*address, server());
            assert!(message.deep_lookup);
            assert!(!message.response);
            assert_eq!(message.questions, vec![question("example.com.")]);
            assert_eq!(message.additional.len(), 1);
            assert_eq!(message.additional[0].rrclass, ClassCode::from_code(1232));
            assert_eq!(message.cookie(), Some(&fixture.cookie()[..]));
        }

        #[test]
        fn additional_records() {
            let fixture = Fixture::new();
            let record = Record {
                name: "example.com.".to_owned(),
                rrtype: RecordType::A,
                rrclass: ClassCode::In,
                ttl: 1,
                rdata: crate::entities::RData::A("192.0.2.5".parse().unwrap()),
            };
            fixture
                .request("example.com.", vec![record.clone()])
                .execute();
            let message = &fixture.channel.written()[0];
            assert_eq!(message.additional.len(), 2);
            assert_eq!(message.additional[0], record);
        }

        #[test]
        fn session_flags() {
            let plain = Fixture::new();
            plain.request("example.com.", Vec::new()).execute();
            assert!(plain.channel.written()[0].deep_lookup);

            let no_recursion =
                Fixture::configured(|session, _| session.deep_lookup_enabled = false);
            no_recursion.request("example.com.", Vec::new()).execute();
            assert!(!no_recursion.channel.written()[0].deep_lookup);

            let no_extension = Fixture::configured(|_, socket| socket.extension_enabled = false);
            no_extension.request("example.com.", Vec::new()).execute();
            assert!(no_extension.channel.written()[0].additional.is_empty());
        }

        #[test]
        #[should_panic(expected = "Cannot execute packet more than once")]
        fn cannot_be_executed_twice() {
            let fixture = Fixture::new();
            let request = fixture.request("example.com.", Vec::new());
            request.execute();
            request.execute();
        }

        #[test]
        fn out_of_ids() {
            let fixture = Fixture::new();
            let other = fixture.request("other.example.", Vec::new());
            while fixture
                .client
                .manager
                .enqueue(other.clone(), server())
                .is_some()
            {}

            let request = fixture.request("example.com.", Vec::new());
            request.execute();

            assert!(fixture.channel.written().is_empty());
            assert!(fixture.result.get().is_err());
        }

        #[test]
        fn write_failure() {
            let fixture = Fixture::new();
            fixture.channel.failing.store(true, Ordering::SeqCst);
            let request = fixture.request("example.com.", Vec::new());
            request.execute();

            let error = fixture.result.get().unwrap_err();
            assert!(error.get_ref().unwrap().source().is_some());
            assert!(fixture.channel.delays().is_empty());
        }
    }

    mod responses {
        use super::*;

        #[test]
        fn completion() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            assert!(fixture.client.manager.request(server(), id).is_some());
            assert!(!request.is_done());

            request.handle_response(response(id, "example.com.", None), SocketType::Datagram);

            assert!(request.is_done());
            assert_eq!(fixture.result.get().unwrap().message().xid, id);
            assert!(fixture.client.manager.request(server(), id).is_none());

            // Whatever comes later does not change the outcome.
            assert!(!request.on_failure("late", None));
        }

        #[test]
        fn wrong_question() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();

            request.handle_response(response(id, "other.example.", None), SocketType::Datagram);
            assert!(!request.is_done());

            let mut two = response(id, "example.com.", None).into_message();
            two.questions.push(question("example.com."));
            request.handle_response(
                InteractionCallbackResponse::new(two, server(), None),
                SocketType::Datagram,
            );
            assert!(!request.is_done());

            let mut other_type = response(id, "example.com.", None).into_message();
            other_type.questions[0].rrtype = RecordType::Aaaa;
            request.handle_response(
                InteractionCallbackResponse::new(other_type, server(), None),
                SocketType::Datagram,
            );
            assert!(!request.is_done());
        }

        #[test]
        fn casing() {
            for checked in [false, true] {
                let fixture =
                    Fixture::configured(|_, socket| socket.casing_checks_enabled = checked);
                let request = fixture.request("ExAmPle.CoM.", Vec::new());
                request.execute();
                let id = fixture.channel.written()[0].xid;

                request.handle_response(response(id, "example.com.", None), SocketType::Datagram);
                assert_eq!(request.is_done(), !checked);
                request.handle_response(response(id, "ExAmPle.CoM.", None), SocketType::Datagram);
                assert!(request.is_done());
            }
        }

        #[test]
        fn server_cookie() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let received = with_cookie(&fixture);

            request.handle_response(
                response(id, "example.com.", Some(received.clone())),
                SocketType::Datagram,
            );

            assert!(request.is_done());
            assert_eq!(fixture.cookie(), received);
        }

        #[test]
        fn bad_cookie() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let ours = fixture.cookie();

            let wrong = [vec![0; 8], ours[..8].to_vec()].concat();
            let short = [ours.clone(), vec![7; 4]].concat();
            let long = [ours.clone(), vec![7; 33]].concat();
            for cookie in [wrong, short, long] {
                request.handle_response(
                    response(id, "example.com.", Some(cookie)),
                    SocketType::Datagram,
                );
                assert!(!request.is_done());
            }
            assert_eq!(fixture.cookie(), ours);
        }

        #[test]
        fn cookieless_server() {
            let fixture = Fixture::new();
            let (first, first_id) = fixture.execute();
            first.handle_response(
                response(first_id, "example.com.", None),
                SocketType::Datagram,
            );
            assert!(first.is_done());

            let manager = &fixture.client.manager;
            manager.set_cookie(&manager.origin(server()), with_cookie(&fixture).into());
            let second = Request::new(
                fixture.client.clone(),
                fixture.channel.clone(),
                server(),
                question("example.com."),
                Vec::new(),
                CompletableFuture::new(),
                empty(),
            );
            second.execute();
            let second_id = fixture.channel.written()[1].xid;
            second.handle_response(
                response(second_id, "example.com.", None),
                SocketType::Datagram,
            );
            assert!(!second.is_done());
        }

        #[test]
        fn cookie_retry() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let received = with_cookie(&fixture);
            let mut refused = response(id, "example.com.", Some(received.clone())).into_message();
            refused.rcode = ResponseCode::Badcookie;
            let refused = InteractionCallbackResponse::new(refused, server(), None);

            request.handle_response(refused.clone(), SocketType::Datagram);

            assert!(!fixture.result.is_done());
            let written = fixture.channel.written();
            assert_eq!(written.len(), 2);
            assert_eq!(written[1].cookie(), Some(&received[..]));
            let retry = fixture
                .client
                .manager
                .request(server(), written[1].xid)
                .unwrap();

            let mut second = refused.into_message();
            second.xid = written[1].xid;
            retry.handle_response(
                InteractionCallbackResponse::new(second, server(), None),
                SocketType::Datagram,
            );

            let error = fixture.result.get().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(fixture.channel.written().len(), 2);
            assert!(
                fixture
                    .client
                    .manager
                    .request(server(), written[1].xid)
                    .is_none()
            );
        }

        #[test]
        fn cookie_refused() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let received = with_cookie(&fixture);
            let mut refused = response(id, "example.com.", Some(received.clone())).into_message();
            refused.rcode = ResponseCode::Badcookie;
            request.handle_response(
                InteractionCallbackResponse::new(refused, server(), None),
                SocketType::Datagram,
            );

            let retry_id = fixture.channel.written()[1].xid;
            let retry = fixture.client.manager.request(server(), retry_id).unwrap();
            retry.handle_response(
                response(retry_id, "example.com.", Some(received)),
                SocketType::Datagram,
            );

            assert_eq!(fixture.result.get().unwrap().message().xid, retry_id);
            assert!(fixture.client.manager.request(server(), id).is_none());
            assert!(fixture.client.manager.request(server(), retry_id).is_none());
        }

        #[test]
        fn server_stops_sending_cookies() {
            let fixture = Fixture::new();
            let manager = &fixture.client.manager;
            manager.set_cookie(&manager.origin(server()), with_cookie(&fixture).into());
            let (request, id) = fixture.execute();

            for _ in 0..2 {
                request.handle_response(response(id, "example.com.", None), SocketType::Datagram);
                assert!(!request.is_done());
            }
            request.handle_response(response(id, "example.com.", None), SocketType::Datagram);
            assert!(request.is_done());
            assert_eq!(fixture.cookie().len(), CLIENT_COOKIE_LENGTH);
        }

        #[test]
        fn extension_refused() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let mut refused = response(id, "example.com.", None).into_message();
            refused.rcode = ResponseCode::Formerr;

            request.handle_response(
                InteractionCallbackResponse::new(refused, server(), None),
                SocketType::Datagram,
            );

            assert!(!fixture.result.is_done());
            let written = fixture.channel.written();
            assert_eq!(written.len(), 2);
            assert!(written[1].additional.is_empty(), "asked without OPT");
            let manager = &fixture.client.manager;
            assert!(manager.is_extension_refused(&manager.origin(server())));
            assert!(
                fixture
                    .request("example.com.", Vec::new())
                    .payload_size
                    .is_none()
            );

            let retry = manager.request(server(), written[1].xid).unwrap();
            retry.handle_response(
                response(written[1].xid, "example.com.", None),
                SocketType::Datagram,
            );
            assert!(fixture.result.get().is_ok());
        }

        #[test]
        fn malformed_opt() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let mut twice =
                response(id, "example.com.", Some(with_cookie(&fixture))).into_message();
            twice.additional.push(twice.additional[0].clone());
            request.handle_response(
                InteractionCallbackResponse::new(twice, server(), None),
                SocketType::Datagram,
            );
            assert!(!request.is_done());

            let mut named = response(id, "example.com.", None).into_message();
            let mut opt = Record::opt(0, 0, 0, 0, vec![]);
            opt.name = "example.com.".to_owned();
            named.additional.push(opt);
            request.handle_response(
                InteractionCallbackResponse::new(named, server(), None),
                SocketType::Datagram,
            );
            assert!(!request.is_done());
        }
    }

    mod timeouts {
        use super::*;

        #[test]
        fn timeout() {
            let fixture = Fixture::configured(|session, _| {
                session.default_timeout = Some(Duration::from_secs(2));
            });
            let (request, id) = fixture.execute();
            assert_eq!(fixture.channel.delays(), [Duration::from_secs(2)]);

            fixture.channel.run_tasks();

            let error = fixture.result.get().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(request.is_done());
            assert!(fixture.client.manager.request(server(), id).is_some());
            assert_eq!(fixture.channel.delays(), [IDENTIFY_BACKOFF]);
            fixture.channel.run_tasks();
            assert!(fixture.client.manager.request(server(), id).is_none());

            let answered = Fixture::configured(|session, _| {
                session.default_timeout = Some(Duration::from_secs(2));
            });
            let (request, id) = answered.execute();
            request.handle_response(response(id, "example.com.", None), SocketType::Datagram);
            answered.channel.run_tasks();
            assert!(answered.result.get().is_ok());
            assert!(answered.channel.delays().is_empty());
        }

        #[test]
        fn cancel() {
            let fixture = Fixture::new();
            let (_, id) = fixture.execute();

            fixture.result.cancel();

            assert!(fixture.client.manager.request(server(), id).is_some());
            fixture.channel.run_tasks();
            assert!(fixture.client.manager.request(server(), id).is_none());
        }
    }

    mod tcp {
        use super::*;

        #[test]
        fn spoofed_truncation() {
            let fixture = Fixture::with_tcp(|_, _| {});
            let (request, id) = fixture.execute();
            let mut spoofed = truncated(id).into_message();
            spoofed.questions = vec![question("other.example.")];

            request.handle_response(
                InteractionCallbackResponse::new(spoofed, server(), Some(server())),
                SocketType::Datagram,
            );

            assert!(fixture.client.connects.lock().unwrap().is_empty());
            assert!(!request.is_done());
        }

        #[test]
        fn fallback_after_server_cookie() {
            let fixture = Fixture::with_tcp(|_, _| {});
            let manager = &fixture.client.manager;
            manager.set_cookie(&manager.origin(server()), with_cookie(&fixture).into());
            let (request, id) = fixture.execute();
            let mut cut = truncated(id).into_message();
            cut.additional = vec![Record::opt(
                0,
                0,
                0,
                0,
                vec![Extension::cookie(with_cookie(&fixture))],
            )];
            request.handle_response(
                InteractionCallbackResponse::new(cut, server(), Some(server())),
                SocketType::Datagram,
            );
            let tcp = FakeChannel::new(SocketType::Stream);
            fixture.client.connected(Ok(tcp.clone()));

            // The TCP response carries no cookie, which is fine over a connection.
            let sent = tcp.written();
            tcp.request()
                .handle_fallback_response(response(sent[0].xid, "example.com.", None));
            assert!(!fixture.result.get().unwrap().message().truncated);
        }

        #[test]
        fn cookie_refused_twice() {
            let fixture = Fixture::with_tcp(|_, _| {});
            let (request, id) = fixture.execute();
            let refused = |id| {
                let mut refused =
                    response(id, "example.com.", Some(with_cookie(&fixture))).into_message();
                refused.rcode = ResponseCode::Badcookie;
                InteractionCallbackResponse::new(refused, server(), None)
            };
            request.handle_response(refused(id), SocketType::Datagram);
            let retry_id = fixture.channel.written()[1].xid;
            let retry = fixture.client.manager.request(server(), retry_id).unwrap();
            retry.handle_response(refused(retry_id), SocketType::Datagram);

            assert_eq!(fixture.client.connects.lock().unwrap().len(), 1);
            let tcp = FakeChannel::new(SocketType::Stream);
            fixture.client.connected(Ok(tcp.clone()));
            let sent = tcp.written();
            tcp.request()
                .handle_fallback_response(response(sent[0].xid, "example.com.", None));
            assert!(fixture.result.get().is_ok());
        }

        #[test]
        fn cookie_refused_truncated() {
            let fixture = Fixture::with_tcp(|session, socket| {
                session.default_timeout = Some(Duration::from_secs(1));
                socket.retry_on_timeout = true;
            });
            let (request, id) = fixture.execute();
            let refused = |id, truncated| {
                let mut refused =
                    response(id, "example.com.", Some(with_cookie(&fixture))).into_message();
                refused.rcode = ResponseCode::Badcookie;
                refused.truncated = truncated;
                InteractionCallbackResponse::new(refused, server(), None)
            };
            request.handle_response(refused(id, false), SocketType::Datagram);
            let retry_id = fixture.channel.written()[1].xid;
            let retry = fixture.client.manager.request(server(), retry_id).unwrap();
            retry.handle_response(refused(retry_id, true), SocketType::Datagram);
            fixture.client.connected(Err(io::Error::other("refused")));

            // The failed TCP retry does not start another one, and the timeout is not needed to fail the query.
            assert!(fixture.client.connects.lock().unwrap().is_empty());
            assert!(fixture.result.is_done());
            let error = fixture.result.get().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }

        #[test]
        fn tcp_fallback() {
            let fixture = Fixture::with_tcp(|_, _| {});
            let (request, id) = fixture.execute();

            request.handle_response(truncated(id), SocketType::Datagram);
            assert!(!fixture.result.is_done());
            assert_eq!(fixture.client.connects.lock().unwrap().len(), 1);

            let tcp = FakeChannel::new(SocketType::Stream);
            fixture.client.connected(Ok(tcp.clone()));

            let sent = tcp.written();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].questions, vec![question("example.com.")]);
            assert!(sent[0].additional.is_empty());
            assert!(!fixture.result.is_done());

            tcp.request()
                .handle_fallback_response(response(sent[0].xid, "example.com.", None));

            let received = fixture.result.get().unwrap();
            assert!(!received.message().truncated);
            assert_eq!(received.message().xid, sent[0].xid);
            assert!(tcp.closed.load(Ordering::SeqCst));
            assert!(
                fixture
                    .client
                    .manager
                    .request(server(), sent[0].xid)
                    .is_none()
            );
            assert!(fixture.client.manager.request(server(), id).is_none());
        }

        #[test]
        fn udp_for_tcp() {
            let fixture = Fixture::with_tcp(|_, _| {});
            let (request, id) = fixture.execute();
            request.handle_response(truncated(id), SocketType::Datagram);
            let tcp = FakeChannel::new(SocketType::Stream);
            fixture.client.connected(Ok(tcp.clone()));

            let sent = tcp.written();
            tcp.request().handle_response(
                response(sent[0].xid, "example.com.", None),
                SocketType::Datagram,
            );

            assert!(!fixture.result.is_done());
        }

        #[test]
        fn truncated_stays() {
            let udp_only = Fixture::new();
            let (request, id) = udp_only.execute();
            request.handle_response(truncated(id), SocketType::Datagram);
            assert!(udp_only.result.get().unwrap().message().truncated);
            assert!(udp_only.client.connects.lock().unwrap().is_empty());

            let tcp = Fixture::with_tcp(|_, _| {});
            let (request, id) = tcp.execute();
            request.handle_response(truncated(id), SocketType::Datagram);
            tcp.client.connected(Err(io::Error::other("refused")));
            assert!(tcp.result.get().unwrap().message().truncated);
        }

        #[test]
        fn tcp_timeout_fallback() {
            let fixture = Fixture::with_tcp(|session, socket| {
                session.default_timeout = Some(Duration::from_secs(1));
                socket.retry_on_timeout = true;
            });
            let (_, _) = fixture.execute();

            fixture.channel.run_tasks();
            assert!(!fixture.result.is_done());
            let tcp = FakeChannel::new(SocketType::Stream);
            fixture.client.connected(Ok(tcp.clone()));
            let tcp_id = tcp.written()[0].xid;
            tcp.request()
                .handle_fallback_response(response(tcp_id, "example.com.", None));

            assert_eq!(fixture.result.get().unwrap().message().xid, tcp_id);
        }

        #[test]
        fn tcp_retry_once() {
            let fixture = Fixture::with_tcp(|session, socket| {
                session.default_timeout = Some(Duration::from_secs(1));
                socket.retry_on_timeout = true;
            });
            let (request, id) = fixture.execute();

            request.handle_response(truncated(id), SocketType::Datagram);
            request.handle_response(truncated(id), SocketType::Datagram);
            fixture.channel.run_tasks();

            assert_eq!(fixture.client.connects.lock().unwrap().len(), 1);
        }

        #[test]
        fn tcp_timeout() {
            let fixture = Fixture::with_tcp(|session, socket| {
                session.default_timeout = Some(Duration::from_secs(1));
                socket.retry_on_timeout = true;
            });
            fixture.execute();

            fixture.channel.run_tasks();
            fixture.client.connected(Err(io::Error::other("refused")));

            let error = fixture.result.get().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                error.get_ref().unwrap().source().unwrap().to_string(),
                "refused"
            );
        }

        #[test]
        fn udp_timeout() {
            let fixture = Fixture::with_tcp(|session, _| {
                session.default_timeout = Some(Duration::from_secs(1));
            });
            fixture.execute();

            fixture.channel.run_tasks();

            assert_eq!(
                fixture.result.get().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            assert!(fixture.client.connects.lock().unwrap().is_empty());
        }
    }
}
