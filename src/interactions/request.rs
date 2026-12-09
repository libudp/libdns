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

use crate::entities::message::{Message, Question};
use crate::entities::record::Record;
use crate::entities::record_type::RecordType;
use crate::errors::context_error::ContextError;
use crate::hooks::work::{Chain, Work, WorkTask};
use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
use crate::managers::connection_manager::ConnectionManager;
use crate::utils::config::client_config::SessionConfig;
use crate::utils::config::client_config::SocketConfig;
use libudp::utils::concurrent::{CompletableFuture, Outcome};
use log::{debug, warn};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const IDENTIFY_BACKOFF: Duration = Duration::from_secs(10);

pub(crate) trait Channel: Send + Sync {
    fn write(&self, address: SocketAddr, message: &Message) -> io::Result<()>;

    fn schedule(&self, delay: Duration, task: Box<dyn FnOnce() + Send>);
}

pub(crate) trait Client: Send + Sync {
    fn manager(&self) -> &ConnectionManager;

    fn session_config(&self) -> &SessionConfig;

    fn socket_config(&self) -> &SocketConfig;

    fn channel(&self) -> io::Result<Arc<dyn Channel>>;

    fn release(&self, _channel: &Arc<dyn Channel>) {}

    fn execute(&self, task: Box<dyn FnOnce() + Send>);
}

pub(crate) struct Request {
    client: Arc<dyn Client>,
    channel: Arc<dyn Channel>,
    address: SocketAddr,
    question: Question,
    additional_records: Vec<Record>,
    result: CompletableFuture<InteractionCallbackResponse>,
    listener: Chain,
    payload_size: Option<u16>,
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
        let payload_size = Self::payload_size(client.as_ref(), &additional_records);
        Arc::new(Self {
            client,
            channel,
            address,
            question,
            additional_records,
            result,
            listener,
            payload_size,
            id: OnceLock::new(),
        })
    }

    fn payload_size(client: &dyn Client, additional_records: &[Record]) -> Option<u16> {
        let config = client.socket_config();
        let size = if config.extension_enabled {
            config.max_buffer_size
        } else {
            0
        };
        // Only add the extra OPT record if there is not already one. This is required as only one is allowed
        // - https://datatracker.ietf.org/doc/html/rfc6891#section-6.1.1
        //
        // We may want to remove this in the future and let the user just specify the opt record in the query.
        let has_opt = additional_records
            .iter()
            .any(|record| record.rrtype == RecordType::OPT);
        (size > 0 && !has_opt).then_some(size)
    }

    pub(crate) fn is_done(&self) -> bool {
        self.result.is_done()
    }

    fn remove_request(self: &Arc<Self>) {
        if let Some(&id) = self.id.get() {
            self.client.manager().remove_request(self.address, id, self);
        }
    }

    pub(crate) fn handle_response(self: &Arc<Self>, response: InteractionCallbackResponse) {
        if self.is_expected(&response) {
            self.result.complete(response);
        }
    }

    fn is_expected(&self, response: &InteractionCallbackResponse) -> bool {
        let questions = &response.message().questions;
        if questions.len() != 1 {
            warn!("Received response with invalid number of questions: {response:?}");
        } else if !self.is_question(&questions[0]) {
            warn!(
                "Received response for a question that is not currently expected. Expected: {:?}, Found: {response:?}",
                self.question
            );
        } else {
            return true;
        }
        false
    }

    fn is_question(&self, question: &Question) -> bool {
        let expected = &self.question;
        expected.name.eq_ignore_ascii_case(&question.name)
            && expected.rrtype == question.rrtype
            && expected.rrclass == question.rrclass
    }

    pub(crate) fn execute(self: &Arc<Self>) {
        assert!(
            self.id.get().is_none(),
            "Cannot execute packet more than once"
        );
        let Some(id) = self
            .client
            .manager()
            .enqueue(Arc::clone(self), self.address)
        else {
            // We did exhaust the id space, fail the query
            let error =
                io::Error::other(format!("Failed to get id for question {:?}", self.question));
            WorkTask::new(self.listener.clone()).on_request(self.address, Err(&error));
            self.on_failure("Failed to send packet", Some(error));
            return;
        };
        self.id.set(id).ok();

        // Ensure we remove the id from the ConnectionManager once the query completes.
        let this = Arc::clone(self);
        self.result
            .when_complete(move |outcome| this.on_complete(outcome));

        debug!(
            "Sending packet with id {id} to {}: {:?}",
            self.address, self.question
        );
        match self.channel.write(self.address, &self.create_message(id)) {
            Ok(()) => {
                WorkTask::new(self.listener.clone()).on_request(self.address, Ok(()));
                self.schedule_timeout();
            }
            Err(error) => {
                WorkTask::new(self.listener.clone()).on_request(self.address, Err(&error));
                self.on_failure("Failed to send packet", Some(error));
            }
        };
    }

    fn create_message(&self, id: u16) -> Message {
        let mut additional = self.additional_records.clone();
        if let Some(size) = self.payload_size {
            additional.push(Record::opt(size, 0, 0, 0, Vec::new()));
        }
        Message {
            xid: id,
            deep_lookup: self.client.session_config().deep_lookup_enabled,
            questions: vec![self.question.clone()],
            additional,
            ..Message::default()
        }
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
        self.result.complete_exceptionally(self.timeout_error());
    }

    fn timeout_error(&self) -> io::Error {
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
                None,
            ),
        )
    }

    pub(crate) fn on_failure(&self, message: &str, error: Option<io::Error>) -> bool {
        if self.result.is_done() {
            return false;
        }
        self.result
            .complete_exceptionally(io::Error::other(ContextError::new(message, error)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::entities::class_code::ClassCode;
    use crate::hooks::work::empty;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type Task = Box<dyn FnOnce() + Send>;

    pub(crate) struct FakeChannel {
        pub(crate) writes: Mutex<Vec<(SocketAddr, Message)>>,
        pub(crate) tasks: Mutex<Vec<(Duration, Task)>>,
        pub(crate) failing: AtomicBool,
    }

    impl FakeChannel {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                writes: Mutex::new(Vec::new()),
                tasks: Mutex::new(Vec::new()),
                failing: AtomicBool::new(false),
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
    }

    impl Channel for FakeChannel {
        fn write(&self, address: SocketAddr, message: &Message) -> io::Result<()> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(io::Error::other("write failed"));
            }
            self.writes.lock().unwrap().push((address, message.clone()));
            Ok(())
        }

        fn schedule(&self, delay: Duration, task: Task) {
            self.tasks.lock().unwrap().push((delay, task));
        }
    }

    pub(crate) struct FakeClient {
        pub(crate) manager: ConnectionManager,
        pub(crate) session: SessionConfig,
        pub(crate) socket: SocketConfig,
        pub(crate) channel: Arc<FakeChannel>,
        pub(crate) released: AtomicUsize,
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
    }

    pub(crate) fn server() -> SocketAddr {
        "192.0.2.1:53".parse().unwrap()
    }

    pub(crate) fn question(name: &str) -> Question {
        Question {
            name: name.to_owned(),
            rrtype: RecordType::A,
            rrclass: ClassCode::IN,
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
            let channel = FakeChannel::new();
            Self {
                client: Arc::new(FakeClient {
                    manager: ConnectionManager::new(),
                    session,
                    socket,
                    channel: channel.clone(),
                    released: AtomicUsize::new(0),
                }),
                channel,
                result: CompletableFuture::new(),
            }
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
    }

    pub(crate) fn response(id: u16, name: &str) -> InteractionCallbackResponse {
        let content = Message {
            xid: id,
            response: true,
            questions: vec![question(name)],
            ..Message::default()
        };
        InteractionCallbackResponse::new(content, "192.0.2.9:4000".parse().unwrap(), Some(server()))
    }

    mod sending {
        use super::*;

        #[test]
        fn query() {
            let fixture = Fixture::new();
            fixture.request("example.com.", Vec::new()).execute();

            let writes = fixture.channel.writes.lock().unwrap();
            let (address, message) = &writes[0];
            assert_eq!(*address, server());
            assert!(message.deep_lookup);
            assert!(!message.response);
            assert_eq!(message.questions, vec![question("example.com.")]);
            assert_eq!(message.additional.len(), 1);
            assert_eq!(message.additional[0].rrclass, ClassCode::from_code(4096));
        }

        #[test]
        fn additional_records() {
            let fixture = Fixture::new();
            let record = Record {
                name: "example.com.".to_owned(),
                rrtype: RecordType::A,
                rrclass: ClassCode::IN,
                ttl: 1,
                rdata: crate::entities::record::RData::A("192.0.2.5".parse().unwrap()),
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

            request.handle_response(response(id, "example.com."));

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

            request.handle_response(response(id, "other.example."));
            assert!(!request.is_done());

            let mut two = response(id, "example.com.").into_message();
            two.questions.push(question("example.com."));
            request.handle_response(InteractionCallbackResponse::new(two, server(), None));
            assert!(!request.is_done());

            let mut other_type = response(id, "example.com.").into_message();
            other_type.questions[0].rrtype = RecordType::AAAA;
            request.handle_response(InteractionCallbackResponse::new(other_type, server(), None));
            assert!(!request.is_done());
        }

        #[test]
        fn truncated_stays() {
            let fixture = Fixture::new();
            let (request, id) = fixture.execute();
            let mut content = response(id, "example.com.").into_message();
            content.truncated = true;
            request.handle_response(InteractionCallbackResponse::new(content, server(), None));
            assert!(fixture.result.get().unwrap().message().truncated);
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
            request.handle_response(response(id, "example.com."));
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
}
