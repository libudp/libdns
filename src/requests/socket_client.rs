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

use crate::entities::message::Message;
use crate::handle::socket_handler::SocketHandler;
use crate::interactions::request::{Channel, Client};
use crate::managers::connection_manager::ConnectionManager;
use crate::utils::config::client_config::SessionConfig;
use crate::utils::config::client_config::SocketConfig;
use bytes::BytesMut;
use libudp::entities::channel::concrete::ThreadChannel as DatagramThreadChannel;
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::hooks::{
    EventListener as DatagramEventListener, ListenerAdapter as DatagramListenerAdapter,
};
use libudp::utils::concurrent::{ExecutorCompletionService, ScheduledThreadPoolExecutor};
use libudp::{
    DefaultSocketManagerBuilder as DatagramManagerBuilder, Message as Datagram,
    SocketManager as DatagramManager,
};
use log::debug;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

const BIND_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct SocketClient {
    manager: ConnectionManager,
    session_config: SessionConfig,
    socket_config: SocketConfig,
    events: ScheduledThreadPoolExecutor,
    owns_events: bool,
    udp_channel: Arc<UdpChannel>,
}

impl SocketClient {
    pub(crate) fn new(
        session_config: SessionConfig,
        socket_config: SocketConfig,
        event_pool: Option<ScheduledThreadPoolExecutor>,
    ) -> io::Result<Arc<Self>> {
        let owns_events = event_pool.is_none();
        let events = match event_pool {
            Some(pool) => pool,
            None => ScheduledThreadPoolExecutor::new(1, 64)?,
        };
        let me = Arc::new(OnceLock::new());
        let udp_channel = bind_udp(&me, &events, &socket_config)?;

        let socket_client = Arc::new(Self {
            manager: ConnectionManager::new(),
            session_config,
            socket_config,
            events,
            owns_events,
            udp_channel,
        });
        me.set(Arc::downgrade(&socket_client)).ok();
        Ok(socket_client)
    }

    #[cfg(test)]
    pub(crate) fn local_address(&self) -> SocketAddr {
        self.udp_channel.manager.local_address()
    }

    pub(crate) fn shutdown(&self) {
        self.udp_channel.manager.shutdown();
        if self.owns_events {
            for shard in self.events.shards() {
                shard.shutdown(Duration::ZERO);
            }
        }
    }

    pub(crate) fn events(&self) -> &ScheduledThreadPoolExecutor {
        &self.events
    }
}

impl Client for SocketClient {
    fn manager(&self) -> &ConnectionManager {
        &self.manager
    }

    fn session_config(&self) -> &SessionConfig {
        &self.session_config
    }

    fn socket_config(&self) -> &SocketConfig {
        &self.socket_config
    }

    fn channel(&self) -> io::Result<Arc<dyn Channel>> {
        Ok(Arc::clone(&self.udp_channel) as Arc<dyn Channel>)
    }

    fn execute(&self, task: Box<dyn FnOnce() + Send>) {
        run(&self.events, task);
    }
}

fn run(events: &ScheduledThreadPoolExecutor, task: impl FnOnce() + Send + 'static) {
    if let Err(error) = events.provide().execute(task) {
        debug!("Failed to run a task, as the pool is shut down: {error}");
    }
}

fn mapped(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) => SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), address.port()),
        IpAddr::V6(_) => address,
    }
}

fn bind_udp(
    me: &Arc<OnceLock<Weak<SocketClient>>>,
    events: &ScheduledThreadPoolExecutor,
    socket_config: &SocketConfig,
) -> io::Result<Arc<UdpChannel>> {
    let (sender, ready) = mpsc::channel();
    let bind = |address: SocketAddr| {
        DatagramManagerBuilder::new()
            .set_local_address(address)
            .set_buffer_size(usize::from(socket_config.max_buffer_size))
            .add_event_listener(UdpAdapter {
                client: Arc::clone(me),
                events: events.clone(),
                ready: sender.clone(),
            })
            .build()
    };
    let manager = bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0))
        .or_else(|_| bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)))?;
    let channel = ready.recv_timeout(BIND_TIMEOUT).map_err(|_| {
        manager.shutdown();
        io::Error::new(
            io::ErrorKind::TimedOut,
            "The UDP socket was not bound in time",
        )
    })?;
    Ok(Arc::new(UdpChannel {
        channel,
        events: events.clone(),
        mapped: manager.local_address().is_ipv6(),
        manager,
    }))
}

struct UdpChannel {
    channel: DatagramThreadChannel<Datagram, Datagram>,
    manager: DatagramManager,
    events: ScheduledThreadPoolExecutor,
    mapped: bool,
}

impl Channel for UdpChannel {
    fn write(&self, address: SocketAddr, message: &Message) -> io::Result<()> {
        let mut content = BytesMut::new();
        message.encode(&mut content)?;
        let recipient = if self.mapped {
            mapped(address)
        } else {
            address
        };
        self.channel.write(Datagram::new(content, recipient))?;
        self.channel.flush()?;
        Ok(())
    }

    fn schedule(&self, delay: Duration, task: Box<dyn FnOnce() + Send>) {
        schedule(self.events.provide(), delay, task);
    }
}

fn schedule(executor: &ExecutorCompletionService, delay: Duration, task: Box<dyn FnOnce() + Send>) {
    if let Err(error) = executor.schedule(delay, task) {
        debug!("Failed to schedule a task, as the pool is shut down: {error}");
    }
}

#[derive(Clone)]
struct UdpAdapter {
    client: Arc<OnceLock<Weak<SocketClient>>>,
    events: ScheduledThreadPoolExecutor,
    ready: mpsc::Sender<DatagramThreadChannel<Datagram, Datagram>>,
}

impl DatagramEventListener<Datagram, Datagram> for UdpAdapter {}

impl DatagramListenerAdapter<Datagram, Datagram> for UdpAdapter {
    async fn on_ready(
        &mut self,
        channel: &mut DatagramChannel<Datagram, Datagram>,
    ) -> io::Result<()> {
        self.ready.send(channel.thread_channel().clone()).ok();
        channel.on_ready();
        Ok(())
    }

    async fn on_message_received(
        &mut self,
        channel: &mut DatagramChannel<Datagram, Datagram>,
        message: Datagram,
    ) -> io::Result<()> {
        let Some(client) = self.client.get().and_then(Weak::upgrade) else {
            return Ok(());
        };
        let local_address = channel.socket_manager().local_address();
        run(&self.events, move || {
            let remote_address = message.socket_address();
            SocketHandler::new(client).handle_datagram(
                message.data(),
                local_address,
                remote_address,
            );
        });
        Ok(())
    }

    async fn write(
        &mut self,
        channel: &mut DatagramChannel<Datagram, Datagram>,
        message: Datagram,
    ) -> io::Result<()> {
        channel.write(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::class_code::ClassCode;
    use crate::entities::message::Question;
    use crate::entities::record::{RData, Record};
    use crate::entities::record_type::RecordType;
    use crate::hooks::work::empty;
    use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
    use crate::interactions::request::Request;
    use libudp::utils::concurrent::CompletableFuture;
    use std::net::UdpSocket;
    use std::thread;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    fn read_query(bytes: &[u8]) -> Message {
        let mut bytes = bytes.to_vec();
        bytes[2] |= 0x80;
        Message::decode(&bytes, false).unwrap()
    }

    fn answer(query: &Message) -> Message {
        Message {
            xid: query.xid,
            response: true,
            questions: query.questions.clone(),
            answers: vec![Record {
                name: query.questions[0].name.clone(),
                rrtype: RecordType::A,
                rrclass: ClassCode::IN,
                ttl: 60,
                rdata: RData::A(ADDRESS),
            }],
            ..Message::default()
        }
    }

    fn server(silent: bool) -> SocketAddr {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = udp.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok((length, client)) = udp.recv_from(&mut buffer) {
                if silent {
                    continue;
                }
                let mut reply = BytesMut::new();
                let query = read_query(&buffer[..length]);
                answer(&query).encode(&mut reply).unwrap();
                udp.send_to(&reply, client).unwrap();
            }
        });
        address
    }

    fn client(timeout: Option<Duration>) -> Arc<SocketClient> {
        let session = SessionConfig {
            default_timeout: timeout,
            ..SessionConfig::default()
        };
        SocketClient::new(session, SocketConfig::default(), None).unwrap()
    }

    fn lookup(
        client: &Arc<SocketClient>,
        server: SocketAddr,
    ) -> io::Result<InteractionCallbackResponse> {
        lookup_on(client, client.channel()?, server)
    }

    fn lookup_on(
        client: &Arc<SocketClient>,
        channel: Arc<dyn Channel>,
        server: SocketAddr,
    ) -> io::Result<InteractionCallbackResponse> {
        let result = CompletableFuture::new();
        let question = Question {
            name: "example.com.".to_owned(),
            rrtype: RecordType::A,
            rrclass: ClassCode::IN,
        };
        let request = Request::new(
            client.clone(),
            channel,
            server,
            question,
            Vec::new(),
            result.clone(),
            empty(),
        );
        request.execute();
        result.get()
    }

    mod sockets {
        use super::*;

        #[test]
        fn pool() {
            let server = server(false);
            let pool = ScheduledThreadPoolExecutor::new(2, 64).unwrap();
            let session = SessionConfig {
                default_timeout: Some(Duration::from_secs(5)),
                ..SessionConfig::default()
            };
            let client =
                SocketClient::new(session, SocketConfig::default(), Some(pool.clone())).unwrap();

            assert_eq!(client.events().shards_total(), 2);
            assert!(lookup(&client, server).is_ok());

            client.shutdown();
            let (sender, done) = mpsc::channel();
            pool.provide()
                .execute(move || sender.send(()).unwrap())
                .unwrap();
            assert!(done.recv_timeout(Duration::from_secs(5)).is_ok());
        }

        #[test]
        fn shared_socket() {
            let server = server(false);
            let client = client(Some(Duration::from_secs(5)));
            let (first, second) = (client.channel().unwrap(), client.channel().unwrap());

            assert!(Arc::ptr_eq(&first, &second));
            client.release(&first);
            assert!(lookup_on(&client, second, server).is_ok());
            client.shutdown();
        }

        #[test]
        fn ipv6_socket() {
            let address: SocketAddr = "192.0.2.1:53".parse().unwrap();
            assert_eq!(mapped(address), "[::ffff:192.0.2.1]:53".parse().unwrap());
            let ipv6: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
            assert_eq!(mapped(ipv6), ipv6);
        }
    }

    mod queries {
        use super::*;

        #[test]
        fn udp() {
            let server = server(false);
            let client = client(Some(Duration::from_secs(5)));

            let response = lookup(&client, server).unwrap();

            assert!(!response.message().truncated);
            assert_eq!(
                response.message().answers[0].address(),
                Some(IpAddr::V4(ADDRESS))
            );
            assert_eq!(response.local_address(), client.local_address());
            assert_eq!(
                response.remote_address().map(|address| address.port()),
                Some(server.port())
            );
            client.shutdown();
        }

        #[test]
        fn many_queries() {
            let server = server(false);
            let client = client(Some(Duration::from_secs(5)));
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let client = client.clone();
                    thread::spawn(move || lookup(&client, server).unwrap())
                })
                .collect();
            for handle in handles {
                assert_eq!(handle.join().unwrap().message().answers.len(), 1);
            }
            client.shutdown();
        }

        #[test]
        fn silence() {
            let server = server(true);
            let client = client(Some(Duration::from_millis(300)));

            let error = lookup(&client, server).unwrap_err();

            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            client.shutdown();
        }
    }
}
