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

use crate::entities::Message;
use crate::handle::packet_buffer_handler::PacketBufferHandler;
use crate::handle::socket_handler::SocketHandler;
use crate::interactions::interaction_callback_response::InteractionCallbackResponse;
use crate::interactions::request::{Channel, Client, OnConnected, Request, SocketType};
use crate::managers::connection_manager::ConnectionManager;
use crate::utils::config::client_config::SessionConfig;
use crate::utils::config::client_config::SocketConfig;
use crate::utils::lock::lock;
use crate::utils::socket_policy::SocketPolicy;
use bytes::BytesMut;
use libev::entities::channel::concrete::ThreadChannel as StreamChannel;
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::requests::sockactions::SocketAction;
use libev::{DefaultSocketManagerBuilder, ManagerBase as _, SocketManager};
use libudp::entities::channel::concrete::ThreadChannel as DatagramThreadChannel;
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::hooks::{
    EventListener as DatagramEventListener, ListenerAdapter as DatagramListenerAdapter,
};
use libudp::requests::sockactions::SocketAction as DatagramSocketAction;
use libudp::utils::concurrent::{ExecutorCompletionService, ScheduledThreadPoolExecutor};
use libudp::{
    DefaultSocketManagerBuilder as DatagramManagerBuilder, Manager, ManagerBase,
    Message as Datagram, SocketManager as DatagramManager,
};
use log::{debug, warn};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

const BIND_TIMEOUT: Duration = Duration::from_secs(5);

// Large enough for a query with the OPT record and a cookie, so the buffer never grows.
const QUERY_CAPACITY: usize = 512;

pub(crate) struct SocketClient {
    manager: ConnectionManager,
    session_config: SessionConfig,
    socket_config: SocketConfig,
    events: ScheduledThreadPoolExecutor,
    owns_events: bool,
    udp_channels: Vec<Arc<UdpChannel>>,
    local_address: Option<SocketAddr>,
    me: Arc<ClientReference>,
    tcp: Option<Tcp>,
    pending_id: AtomicU64,
    idle: Arc<Mutex<Channels>>,
}

/// The client itself, set once it is created, so the adapters of its sockets can reach it.
type ClientReference = OnceLock<Weak<SocketClient>>;

type Channels = HashMap<SocketAddr, Arc<dyn Channel>>;

struct Tcp {
    manager: SocketManager,
    pending: Arc<Pending>,
}

impl SocketClient {
    pub(crate) fn new(
        session_config: SessionConfig,
        socket_config: SocketConfig,
        local_address: Option<SocketAddr>,
        tcp_enabled: bool,
        event_pool: Option<ScheduledThreadPoolExecutor>,
    ) -> io::Result<Arc<Self>> {
        let owns_events = event_pool.is_none();
        let events = match event_pool {
            Some(pool) => pool,
            None => ScheduledThreadPoolExecutor::new(1, 64)?,
        };
        let me = Arc::new(OnceLock::new());
        // A fixed local port can only be bound once.
        let count = match socket_config.socket_policy {
            SocketPolicy::All if local_address.is_some_and(|address| address.port() != 0) => 1,
            SocketPolicy::All => socket_config.socket_count,
            SocketPolicy::None => 0,
        };
        let udp_channels = (0..count)
            .map(|_| bind_udp(&me, &events, &socket_config, local_address))
            .collect::<io::Result<Vec<_>>>()?;

        let tcp = if tcp_enabled {
            let pending = Arc::new(Pending::default());
            let manager = DefaultSocketManagerBuilder::new()
                .set_connect_timeout(connect_timeout(&session_config))
                .add_event_listener_provider({
                    let (events, pending) = (events.clone(), Arc::clone(&pending));
                    move || TcpAdapter::new(events.clone(), Arc::clone(&pending))
                })
                .build()?;
            Some(Tcp { manager, pending })
        } else {
            None
        };

        let socket_client = Arc::new(Self {
            manager: ConnectionManager::new(),
            session_config,
            socket_config,
            events,
            owns_events,
            udp_channels,
            local_address,
            me: Arc::clone(&me),
            tcp,
            pending_id: AtomicU64::new(0),
            idle: Arc::new(Mutex::new(HashMap::new())),
        });
        me.set(Arc::downgrade(&socket_client)).ok();
        Ok(socket_client)
    }

    #[cfg(test)]
    pub(crate) fn local_address(&self) -> SocketAddr {
        self.udp_channels[0].manager.local_address()
    }

    pub(crate) fn shutdown(&self) {
        for udp_channel in &self.udp_channels {
            udp_channel.manager.shutdown();
        }
        for (_, channel) in lock(&self.idle).drain() {
            channel.close();
        }
        if let Some(tcp) = &self.tcp {
            tcp.manager.shutdown();
        }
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
        if self.udp_channels.is_empty() {
            let channel = bind_udp(
                &self.me,
                &self.events,
                &self.socket_config,
                self.local_address,
            )?;
            return Ok(channel as Arc<dyn Channel>);
        }
        let index = rand::random_range(0..self.udp_channels.len());
        Ok(Arc::clone(&self.udp_channels[index]) as Arc<dyn Channel>)
    }

    fn release(&self, channel: &Arc<dyn Channel>) {
        if self.udp_channels.is_empty() {
            channel.close();
        }
    }

    fn release_connection(&self, channel: Arc<dyn Channel>) {
        let timeout = self.socket_config.tcp_idle_timeout;
        let Some(address) = channel.connected_to().filter(|_| !timeout.is_zero()) else {
            channel.close();
            return;
        };
        // One unused connection is kept per server, RFC 7766, section 6.2.1.
        if let Some(old) = lock(&self.idle).insert(address, Arc::clone(&channel)) {
            if !Arc::ptr_eq(&old, &channel) {
                old.close();
            }
        }
        let idle = Arc::clone(&self.idle);
        schedule(
            self.events.provide(),
            timeout,
            Box::new(move || {
                let mut idle = lock(&idle);
                if idle
                    .get(&address)
                    .is_some_and(|current| Arc::ptr_eq(current, &channel))
                {
                    idle.remove(&address);
                    channel.close();
                }
            }),
        );
    }

    fn execute(&self, task: Box<dyn FnOnce() + Send>) {
        run(&self.events, task);
    }

    fn is_tcp_enabled(&self) -> bool {
        self.tcp.is_some()
    }

    fn connect(&self, address: SocketAddr, on_connected: OnConnected) {
        let Some(tcp) = &self.tcp else {
            run(&self.events, move || {
                on_connected(Err(io::ErrorKind::Unsupported.into()))
            });
            return;
        };
        let reused = lock(&self.idle)
            .remove(&address)
            .filter(|channel| channel.connected_to().is_some());
        if let Some(channel) = reused {
            run(&self.events, move || on_connected(Ok(channel)));
            return;
        }
        let id = self.pending_id.fetch_add(1, Ordering::Relaxed);
        tcp.pending.add(address, id, on_connected);
        let connected = match tcp.manager.connect(address) {
            Ok(connected) => connected,
            Err(error) => {
                if let Some(on_connected) = tcp.pending.take_id(address, id) {
                    run(&self.events, move || on_connected(Err(error)));
                }
                return;
            }
        };
        let (pending, outcome) = (Arc::clone(&tcp.pending), connected.clone());
        connected.when_complete(move |_| {
            if let Err(error) = outcome.get() {
                if let Some(on_connected) = pending.take_id(address, id) {
                    on_connected(Err(error));
                }
            }
        });
        let pending = Arc::clone(&tcp.pending);
        let timeout = connect_timeout(&self.session_config);
        let schedule = self.events.provide().schedule(timeout, move || {
            if let Some(on_connected) = pending.take_id(address, id) {
                on_connected(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "Failed to connect to {address} in {} milliseconds",
                        timeout.as_millis()
                    ),
                )));
            }
        });
        if let Err(error) = schedule {
            warn!("Failed to schedule the connect timeout: {error}");
        }
    }
}

fn connect_timeout(session_config: &SessionConfig) -> Duration {
    // Set the connect timeout to the same as the default timeout as otherwise it might take a long
    // time for the query to fail in case of a connection timeout.
    session_config
        .default_timeout
        .filter(|timeout| !timeout.is_zero())
        .unwrap_or(DEFAULT_CONNECT_TIMEOUT)
}

fn run(events: &ScheduledThreadPoolExecutor, task: impl FnOnce() + Send + 'static) {
    if let Err(error) = events.provide().execute(task) {
        debug!("Failed to run a task, as the pool is shut down: {error}");
    }
}

#[derive(Default)]
struct Pending(Mutex<Queues>);

type Queues = HashMap<SocketAddr, VecDeque<(u64, OnConnected)>>;

impl Pending {
    fn add(&self, address: SocketAddr, id: u64, on_connected: OnConnected) {
        lock(&self.0)
            .entry(address)
            .or_default()
            .push_back((id, on_connected));
    }

    fn take(&self, address: SocketAddr) -> Option<OnConnected> {
        let mut pending = lock(&self.0);
        let queue = pending.get_mut(&address)?;
        let (_, on_connected) = queue.pop_front()?;
        if queue.is_empty() {
            pending.remove(&address);
        }
        Some(on_connected)
    }

    fn take_id(&self, address: SocketAddr, id: u64) -> Option<OnConnected> {
        let mut pending = lock(&self.0);
        let queue = pending.get_mut(&address)?;
        let position = queue.iter().position(|(queued, _)| *queued == id)?;
        let (_, on_connected) = queue.remove(position)?;
        if queue.is_empty() {
            pending.remove(&address);
        }
        Some(on_connected)
    }
}

fn mapped(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) => SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), address.port()),
        IpAddr::V6(_) => address,
    }
}

fn bind_udp(
    me: &Arc<ClientReference>,
    events: &ScheduledThreadPoolExecutor,
    socket_config: &SocketConfig,
    local_address: Option<SocketAddr>,
) -> io::Result<Arc<UdpChannel>> {
    let (sender, ready) = mpsc::channel();
    let bind = |address: SocketAddr| {
        // A socket is handled by a single shard, the default pool would start one per core for every socket.
        DatagramManagerBuilder::new()
            .set_socket_pool(ScheduledThreadPoolExecutor::new(1, 64)?)
            .set_local_address(address)
            .set_buffer_size(usize::from(socket_config.max_buffer_size))
            .add_event_listener(UdpAdapter {
                client: Arc::clone(me),
                events: events.clone(),
                ready: sender.clone(),
            })
            .build()
    };
    let manager = match local_address {
        Some(address) => bind(address)?,
        None => bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0))
            .or_else(|_| bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)))?,
    };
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
    fn socket_type(&self) -> SocketType {
        SocketType::Datagram
    }

    fn write(&self, address: SocketAddr, id: u16, message: &Message) -> io::Result<()> {
        let mut content = BytesMut::with_capacity(QUERY_CAPACITY);
        message.encode(&mut content)?;
        content[..2].copy_from_slice(&id.to_be_bytes());
        let recipient = if self.mapped {
            mapped(address)
        } else {
            address
        };
        self.channel
            .send_message(Datagram::new(content, recipient))
            .complete()?;
        Ok(())
    }

    fn schedule(&self, delay: Duration, task: Box<dyn FnOnce() + Send>) {
        schedule(self.events.provide(), delay, task);
    }

    fn attach(&self, _request: Arc<Request>) {}

    fn close(&self) {
        self.channel.close().ok();
        self.manager.shutdown();
    }

    fn is_local(&self, address: SocketAddr) -> bool {
        address == self.manager.local_address()
    }

    fn is_reachable(&self, address: SocketAddr) -> bool {
        self.mapped || address.is_ipv4()
    }
}

#[derive(Clone)]
struct UdpAdapter {
    client: Arc<ClientReference>,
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
        let Manager::Socket(manager) = channel.manager() else {
            return Ok(());
        };
        let Some(remote_address) = message.address().as_socket() else {
            return Ok(());
        };
        let local_address = manager.local_address();
        run(&self.events, move || {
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

struct TcpChannel {
    channel: StreamChannel<BytesMut, BytesMut>,
    events: ScheduledThreadPoolExecutor,
    attached: Arc<Mutex<Attached>>,
    remote: Option<SocketAddr>,
    open: Arc<AtomicBool>,
}

/// The query that is asked over a connection.
type Attached = Option<Arc<Request>>;

impl Channel for TcpChannel {
    fn socket_type(&self) -> SocketType {
        SocketType::Stream
    }

    fn write(&self, _address: SocketAddr, id: u16, message: &Message) -> io::Result<()> {
        let mut content = BytesMut::with_capacity(QUERY_CAPACITY);
        PacketBufferHandler::write(message, &mut content)?;
        // The message follows its length of two bytes.
        content[2..4].copy_from_slice(&id.to_be_bytes());
        self.channel.send_message(content).complete()?;
        Ok(())
    }

    fn schedule(&self, delay: Duration, task: Box<dyn FnOnce() + Send>) {
        schedule(self.events.provide(), delay, task);
    }

    fn attach(&self, request: Arc<Request>) {
        *lock(&self.attached) = Some(request);
    }

    fn close(&self) {
        self.open.store(false, Ordering::SeqCst);
        self.channel.close().ok();
    }

    fn connected_to(&self) -> Option<SocketAddr> {
        self.remote.filter(|_| self.open.load(Ordering::SeqCst))
    }
}

fn schedule(executor: &ExecutorCompletionService, delay: Duration, task: Box<dyn FnOnce() + Send>) {
    if let Err(error) = executor.schedule(delay, task) {
        debug!("Failed to schedule a task, as the pool is shut down: {error}");
    }
}

struct TcpAdapter {
    events: ScheduledThreadPoolExecutor,
    pending: Arc<Pending>,
    attached: Arc<Mutex<Attached>>,
    framing: PacketBufferHandler,
    remote: Option<SocketAddr>,
    open: Arc<AtomicBool>,
}

impl TcpAdapter {
    fn new(events: ScheduledThreadPoolExecutor, pending: Arc<Pending>) -> Self {
        Self {
            events,
            pending,
            attached: Arc::new(Mutex::new(None)),
            framing: PacketBufferHandler::default(),
            remote: None,
            open: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl EventListener<BytesMut, BytesMut> for TcpAdapter {}

impl ListenerAdapter<BytesMut, BytesMut> for TcpAdapter {
    async fn on_ready(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        channel.on_ready();
        self.remote = channel.remote_address();
        match self.remote.and_then(|address| self.pending.take(address)) {
            Some(on_connected) => {
                let tcp = Arc::new(TcpChannel {
                    channel: channel.thread_channel().clone(),
                    events: self.events.clone(),
                    attached: Arc::clone(&self.attached),
                    remote: self.remote,
                    open: Arc::clone(&self.open),
                });
                run(&self.events, move || {
                    on_connected(Ok(tcp as Arc<dyn Channel>))
                });
            }
            None => channel.close(),
        }
        Ok(())
    }

    async fn on_message_received(
        &mut self,
        _channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        let Some(request) = lock(&self.attached).clone() else {
            return Ok(());
        };
        for result in self.framing.read(&message) {
            if result.is_err() {
                // The stream is broken, the connection is not used again.
                self.open.store(false, Ordering::SeqCst);
            }
            let (request, remote) = (Arc::clone(&request), self.remote);
            run(&self.events, move || match result {
                Ok(content) => request.handle_fallback_response(InteractionCallbackResponse::new(
                    content,
                    SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
                    remote,
                )),
                Err(error) => request.on_fallback_failure(error),
            });
        }
        Ok(())
    }

    async fn on_channel_disconnect(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        self.open.store(false, Ordering::SeqCst);
        if let Some(request) = lock(&self.attached).clone() {
            run(&self.events, move || {
                request.on_fallback_failure(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "The connection was closed",
                ))
            });
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn write(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        channel.write(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{ClassCode, Question, RData, Record, RecordType};
    use crate::hooks::work::empty;
    use libudp::utils::concurrent::CompletableFuture;
    use std::collections::HashSet;
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::thread;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    fn read_query(bytes: &[u8]) -> Message {
        let mut bytes = bytes.to_vec();
        bytes[2] |= 0x80;
        Message::decode(&bytes, false).unwrap()
    }

    fn answer(query: &Message, truncated: bool) -> Message {
        Message {
            xid: query.xid,
            response: true,
            truncated,
            questions: query.questions.clone(),
            answers: if truncated {
                Vec::new()
            } else {
                vec![Record {
                    name: query.questions[0].name.clone(),
                    rrtype: RecordType::A,
                    rrclass: ClassCode::In,
                    ttl: 60,
                    rdata: RData::A(ADDRESS),
                }]
            },
            ..Message::default()
        }
    }

    fn server(truncated: bool, silent: bool, tcp: bool) -> SocketAddr {
        let (udp, listener) = (0..50)
            .find_map(|_| {
                // The TCP port is taken first: Windows gives out UDP ports one after another, so all of them can
                // fall into a range that is excluded for TCP.
                let listener = match tcp {
                    true => Some(TcpListener::bind("127.0.0.1:0").ok()?),
                    false => None,
                };
                let port = match &listener {
                    Some(listener) => listener.local_addr().ok()?.port(),
                    None => 0,
                };
                let udp = UdpSocket::bind(("127.0.0.1", port)).ok()?;
                Some((udp, listener))
            })
            .unwrap();
        let address = udp.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok((length, client)) = udp.recv_from(&mut buffer) {
                if silent {
                    continue;
                }
                let mut reply = BytesMut::new();
                let query = read_query(&buffer[..length]);
                answer(&query, truncated).encode(&mut reply).unwrap();
                udp.send_to(&reply, client).unwrap();
            }
        });
        if let Some(listener) = listener {
            thread::spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    lock(&ACCEPTS).push(address);
                    // Every query of the connection is answered until the client closes it.
                    thread::spawn(move || {
                        let mut length = [0; 2];
                        while stream.read_exact(&mut length).is_ok() {
                            let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                            stream.read_exact(&mut query).unwrap();
                            let mut reply = BytesMut::new();
                            let answer = answer(&read_query(&query), false);
                            PacketBufferHandler::write(&answer, &mut reply).unwrap();
                            stream.write_all(&reply).unwrap();
                        }
                    });
                }
            });
        }
        address
    }

    static ACCEPTS: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

    fn accepts(server: SocketAddr) -> usize {
        lock(&ACCEPTS)
            .iter()
            .filter(|&&accepted| accepted == server)
            .count()
    }

    fn client(timeout: Option<Duration>, tcp: bool) -> Arc<SocketClient> {
        let session = SessionConfig {
            default_timeout: timeout,
            ..SessionConfig::default()
        };
        let socket = SocketConfig {
            socket_count: 1,
            ..SocketConfig::default()
        };
        SocketClient::new(session, socket, None, tcp, None).unwrap()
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
            rrclass: ClassCode::In,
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

    fn client_with(policy: SocketPolicy) -> Arc<SocketClient> {
        let session = SessionConfig {
            default_timeout: Some(Duration::from_secs(5)),
            ..SessionConfig::default()
        };
        let socket = SocketConfig {
            socket_policy: policy,
            socket_count: 1,
            ..SocketConfig::default()
        };
        SocketClient::new(session, socket, None, false, None).unwrap()
    }

    fn is_closed(channel: &Arc<dyn Channel>, server: SocketAddr) -> bool {
        (0..100).any(|_| {
            thread::sleep(Duration::from_millis(20));
            channel.write(server, 0, &Message::default()).is_err()
        })
    }

    mod sockets {
        use super::*;

        #[test]
        fn pool() {
            let server = server(false, false, false);
            let pool = ScheduledThreadPoolExecutor::new(2, 64).unwrap();
            let session = SessionConfig {
                default_timeout: Some(Duration::from_secs(5)),
                ..SessionConfig::default()
            };
            let client = SocketClient::new(
                session,
                SocketConfig::default(),
                None,
                false,
                Some(pool.clone()),
            )
            .unwrap();

            assert_eq!(client.events().shard_count(), 2);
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
            let server = server(false, false, false);
            let client = client_with(SocketPolicy::All);
            let (first, second) = (client.channel().unwrap(), client.channel().unwrap());

            assert!(Arc::ptr_eq(&first, &second));
            client.release(&first);
            assert!(lookup_on(&client, second, server).is_ok());
            client.shutdown();
        }

        #[test]
        fn socket_per_lookup() {
            let server = server(false, false, false);
            let client = client_with(SocketPolicy::None);
            let (first, second) = (client.channel().unwrap(), client.channel().unwrap());

            assert!(!Arc::ptr_eq(&first, &second));
            assert!(lookup_on(&client, first.clone(), server).is_ok());
            assert!(lookup_on(&client, second.clone(), server).is_ok());

            client.release(&first);
            assert!(is_closed(&first, server));
            assert!(lookup_on(&client, second.clone(), server).is_ok());
            client.release(&second);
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
            let server = server(false, false, false);
            let client = client(Some(Duration::from_secs(5)), false);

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
            let server = server(false, false, false);
            let client = client(Some(Duration::from_secs(5)), false);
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
            let server = server(false, true, false);
            let client = client(Some(Duration::from_millis(300)), false);

            let error = lookup(&client, server).unwrap_err();

            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            client.shutdown();
        }

        #[test]
        fn tcp_fallback() {
            let server = server(true, false, true);
            let client = client(Some(Duration::from_secs(5)), true);

            let response = lookup(&client, server).unwrap();

            assert!(!response.message().truncated);
            assert_eq!(response.message().answers.len(), 1);
            client.shutdown();
        }

        #[test]
        fn reused_connection() {
            let server = server(true, false, true);
            let client = client(Some(Duration::from_secs(5)), true);

            for _ in 0..3 {
                let response = lookup(&client, server).unwrap();
                assert_eq!(response.message().answers.len(), 1);
            }
            assert_eq!(accepts(server), 1);
            client.shutdown();
        }

        #[test]
        fn random_ports() {
            let session = SessionConfig {
                default_timeout: Some(Duration::from_secs(5)),
                ..SessionConfig::default()
            };
            let client =
                SocketClient::new(session, SocketConfig::default(), None, false, None).unwrap();
            let ports: HashSet<u16> = client
                .udp_channels
                .iter()
                .map(|channel| channel.manager.local_address().port())
                .collect();
            assert_eq!(ports.len(), 4);
            for channel in &client.udp_channels {
                assert_eq!(channel.manager.socket_pool().shard_count(), 1);
            }

            let server = server(false, false, false);
            for _ in 0..8 {
                assert!(lookup(&client, server).is_ok());
            }
            client.shutdown();
        }

        #[test]
        fn response_on_other_socket() {
            let server = server(false, false, false);
            let client = client(Some(Duration::from_millis(300)), false);
            let channel = client.channel().unwrap();
            let other = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1);

            assert!(channel.is_local(client.local_address()));
            assert!(!channel.is_local(other));
            assert!(lookup_on(&client, channel, server).is_ok());
            client.shutdown();
        }
    }

    mod connections {
        use super::*;

        #[test]
        fn connect_failure() {
            let server = server(true, false, false);
            let client = client(Some(Duration::from_millis(500)), true);
            let (sender, receiver) = mpsc::channel();

            client.connect(
                server,
                Box::new(move |result| {
                    let _ = sender.send(result.err());
                }),
            );

            let error = receiver
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            assert!(matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused
            ));
            client.shutdown();
        }

        #[test]
        fn pending() {
            let pending = Pending::default();
            let first: SocketAddr = "192.0.2.1:53".parse().unwrap();
            let second: SocketAddr = "192.0.2.2:53".parse().unwrap();
            let (sender, receiver) = mpsc::channel();
            for (address, id) in [(first, 1), (first, 2), (second, 3)] {
                let sender = sender.clone();
                pending.add(address, id, Box::new(move |_| sender.send(id).unwrap()));
            }

            pending.take_id(first, 2).unwrap()(Err(io::ErrorKind::TimedOut.into()));
            pending.take(first).unwrap()(Err(io::ErrorKind::TimedOut.into()));
            assert!(pending.take(first).is_none());
            assert!(pending.take_id(second, 9).is_none());
            pending.take(second).unwrap()(Err(io::ErrorKind::TimedOut.into()));

            assert_eq!(receiver.try_iter().collect::<Vec<_>>(), [2, 1, 3]);
        }
    }
}
