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

use crate::interactions::request::Request;
use crate::utils::lock::lock;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) const CLIENT_COOKIE_LENGTH: usize = 8;

/// How long the local address picked for a server is used before it is picked again.
const LOCAL_ADDRESS_TIMEOUT: Duration = Duration::from_secs(1);

/// The number of responses without a cookie after which a server is taken to no longer send cookies.
const MAX_COOKIE_MISSES: u8 = 3;

const CAPACITY: usize = 1 << 16;

/// A server as seen from a local address, the client cookies differ per local address, RFC 7873, section 4.1.
pub(crate) type Origin = (IpAddr, SocketAddr);

/// What is known about a server.
#[derive(Default)]
struct OriginInfo {
    /// The client cookie, followed by the server cookie once the server sent one.
    cookie: Option<Bytes>,
    /// Whether the server failed a query with the OPT record, RFC 6891, section 7.
    extension_refused: bool,
    /// The number of responses without a cookie since the last one with a cookie.
    cookie_misses: u8,
}

pub(crate) struct ConnectionManager {
    connections: Mutex<HashMap<SocketAddr, Arc<Mutex<Connection>>>>,
    origins: Mutex<HashMap<Origin, OriginInfo>>,
    /// The local address picked for every server, with the time it was picked.
    local_addresses: Mutex<HashMap<SocketAddr, (IpAddr, Instant)>>,
}

impl ConnectionManager {
    pub(crate) fn new() -> Self {
        Self {
            connections: Mutex::new(HashMap::new()),
            origins: Mutex::new(HashMap::new()),
            local_addresses: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn enqueue(&self, request: Arc<Request>, address: SocketAddr) -> Option<u16> {
        let connection = self.connection(address);
        let mut connection = lock(&connection);
        // None means that every id is in use. In this case return early and not store the request in the map.
        if connection.requests.len() >= CAPACITY {
            return None;
        }
        // Every id is equally likely, RFC 5452, section 9.2.
        let id = loop {
            let id = rand::random::<u16>();
            if !connection.requests.contains_key(&id) {
                break id;
            }
        };
        connection.requests.insert(id, request);
        Some(id)
    }

    pub(crate) fn request(&self, address: SocketAddr, id: u16) -> Option<Arc<Request>> {
        let connection = lock(&self.connections).get(&canonical(address))?.clone();
        lock(&connection).requests.get(&id).cloned()
    }

    pub(crate) fn remove_request(
        &self,
        address: SocketAddr,
        id: u16,
        request: &Arc<Request>,
    ) -> bool {
        let found = lock(&self.connections).get(&canonical(address)).cloned();
        if found.is_none() {
            return false;
        }
        let connection = found.unwrap();
        let mut connection = lock(&connection);
        let is_current = connection
            .requests
            .get(&id)
            .is_some_and(|current| Arc::ptr_eq(current, request));
        if !is_current {
            return false;
        }
        connection.requests.remove(&id);
        true
    }

    /// The server as seen from the local address the system sends to it from.
    pub(crate) fn origin(&self, address: SocketAddr) -> Origin {
        let address = canonical(address);
        let now = Instant::now();
        let cached = lock(&self.local_addresses)
            .get(&address)
            .filter(|(_, picked)| now.duration_since(*picked) < LOCAL_ADDRESS_TIMEOUT)
            .map(|(local, _)| *local);
        if let Some(local) = cached {
            return (local, address);
        }
        let unspecified = match address {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        // Connecting a datagram socket sends nothing, it only picks the local address.
        let local = UdpSocket::bind((unspecified, 0))
            .and_then(|socket| {
                socket.connect(address)?;
                socket.local_addr()
            })
            .map_or(unspecified, |local| local.ip());
        lock(&self.local_addresses).insert(address, (local, now));
        (local, address)
    }

    pub(crate) fn cookie(&self, origin: &Origin) -> Bytes {
        let mut origins = lock(&self.origins);
        origins
            .entry(*origin)
            .or_default()
            .cookie
            .get_or_insert_with(|| {
                let mut cookie = [0; CLIENT_COOKIE_LENGTH];
                rand::fill(&mut cookie);
                Bytes::copy_from_slice(&cookie)
            })
            .clone()
    }

    pub(crate) fn set_cookie(&self, origin: &Origin, cookie: Bytes) {
        let mut origins = lock(&self.origins);
        let info = origins.entry(*origin).or_default();
        info.cookie = Some(cookie);
        info.cookie_misses = 0;
    }

    /// Notes a response without a cookie from a server that sent one before. Returns whether the server is taken
    /// to no longer send cookies, then its cookie is forgotten and the response may be used, RFC 7873, section 5.3.
    pub(crate) fn miss_cookie(&self, origin: &Origin) -> bool {
        let mut origins = lock(&self.origins);
        let info = origins.entry(*origin).or_default();
        info.cookie_misses += 1;
        if info.cookie_misses < MAX_COOKIE_MISSES {
            return false;
        }
        info.cookie_misses = 0;
        if let Some(cookie) = &mut info.cookie {
            cookie.truncate(CLIENT_COOKIE_LENGTH);
        }
        true
    }

    pub(crate) fn is_extension_refused(&self, origin: &Origin) -> bool {
        lock(&self.origins)
            .get(origin)
            .is_some_and(|info| info.extension_refused)
    }

    pub(crate) fn refuse_extension(&self, origin: &Origin) {
        lock(&self.origins)
            .entry(*origin)
            .or_default()
            .extension_refused = true;
    }

    fn connection(&self, address: SocketAddr) -> Arc<Mutex<Connection>> {
        let address = canonical(address);
        let mut connections = lock(&self.connections);
        if let Some(connection) = connections.get(&address) {
            return connection.clone();
        }

        let connection = Arc::new(Mutex::new(Connection::new()));
        connections.insert(address, connection.clone());
        // Also add the mapping for the IPv4-compatible IPv6 address, or for the IPv4 address if this IPv6
        // address is compatible.
        if let Some(mirror) = mirror_address(address) {
            connections
                .entry(mirror)
                .or_insert_with(|| connection.clone());
        }
        connection
    }
}

struct Connection {
    requests: HashMap<u16, Arc<Request>>,
}

impl Connection {
    fn new() -> Self {
        Self {
            requests: HashMap::new(),
        }
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => address,
        },
        address => address,
    }
}

fn mirror_address(address: SocketAddr) -> Option<SocketAddr> {
    let port = address.port();
    match address.ip() {
        IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST => {
            Some(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port))
        }
        IpAddr::V4(ip) => Some(SocketAddr::new(
            Ipv6Addr::from(u128::from(u32::from(ip))).into(),
            port,
        )),
        IpAddr::V6(ip) if ip.is_loopback() => {
            Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port))
        }
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            let compatible = octets[..12].iter().all(|&octet| octet == 0);
            compatible.then(|| {
                SocketAddr::new(
                    Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]).into(),
                    port,
                )
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interactions::request::tests::Fixture;
    use std::collections::HashSet;

    type Manager = ConnectionManager;

    fn new_request() -> Arc<Request> {
        Fixture::new().request("example.com.", Vec::new())
    }

    fn address(address: &str, port: u16) -> SocketAddr {
        SocketAddr::new(address.parse().unwrap(), port)
    }

    fn server() -> SocketAddr {
        address("192.0.2.1", 53)
    }

    fn other() -> SocketAddr {
        address("192.0.2.2", 53)
    }

    fn enqueue_all(manager: &Manager, address: SocketAddr, request: &Arc<Request>) -> Vec<u16> {
        let mut ids = Vec::new();
        for _ in 0..CAPACITY {
            let id = manager.enqueue(request.clone(), address).unwrap();
            assert!(Arc::ptr_eq(&manager.request(address, id).unwrap(), request));
            ids.push(id);
        }
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), CAPACITY);
        ids
    }

    mod requests {
        use super::*;

        #[test]
        fn exhaustion() {
            let (manager, request) = (Manager::new(), new_request());
            enqueue_all(&manager, server(), &request);
            assert_eq!(manager.enqueue(request.clone(), server()), None);
            assert!(manager.enqueue(request.clone(), other()).is_some());
        }

        #[test]
        fn random_ids() {
            let (manager, request) = (Manager::new(), new_request());
            let ids: Vec<u16> = (0..100)
                .map(|_| manager.enqueue(request.clone(), server()).unwrap())
                .collect();
            let mut ascending = ids.clone();
            ascending.sort_unstable();
            let descending: Vec<u16> = ascending.iter().rev().copied().collect();
            assert_ne!(ids, ascending);
            assert_ne!(ids, descending);
            // All 16 bits are used, not a part of the range.
            assert!(ids.iter().any(|&id| id >= 1 << 14));
            assert!(ids.iter().any(|&id| id < 1 << 14));
        }

        #[test]
        fn release() {
            let (manager, request) = (Manager::new(), new_request());
            let first = enqueue_all(&manager, server(), &request);
            assert_eq!(manager.enqueue(request.clone(), server()), None);
            for &id in &first {
                assert!(manager.remove_request(server(), id, &request));
            }

            let second = enqueue_all(&manager, server(), &request);
            assert_eq!(
                first.iter().collect::<HashSet<_>>(),
                second.iter().collect::<HashSet<_>>()
            );
            assert_ne!(first, second);
            assert_eq!(manager.enqueue(request, server()), None);
        }

        #[test]
        fn reuse() {
            let (manager, request, other_request) = (Manager::new(), new_request(), new_request());
            let ids = enqueue_all(&manager, server(), &request);
            assert!(manager.remove_request(server(), ids[0], &request));

            assert_eq!(
                manager.enqueue(other_request.clone(), server()),
                Some(ids[0])
            );
            assert!(Arc::ptr_eq(
                &manager.request(server(), ids[0]).unwrap(),
                &other_request
            ));
        }

        #[test]
        fn lookup() {
            let (manager, request, other_request) = (Manager::new(), new_request(), new_request());
            let id = manager.enqueue(request.clone(), server()).unwrap();
            let other_id = manager.enqueue(other_request.clone(), server()).unwrap();

            assert_ne!(id, other_id);
            assert!(Arc::ptr_eq(
                &manager.request(server(), id).unwrap(),
                &request
            ));
            assert!(Arc::ptr_eq(
                &manager.request(server(), other_id).unwrap(),
                &other_request
            ));
            assert!(manager.request(other(), id).is_none());
        }

        #[test]
        fn removal() {
            let (manager, request) = (Manager::new(), new_request());
            let id = manager.enqueue(request.clone(), server()).unwrap();

            assert!(!manager.remove_request(server(), id, &new_request()));
            assert!(!manager.remove_request(other(), id, &request));
            assert!(Arc::ptr_eq(
                &manager.request(server(), id).unwrap(),
                &request
            ));
            assert!(manager.remove_request(server(), id, &request));
            assert!(manager.request(server(), id).is_none());
            assert!(!manager.remove_request(server(), id, &request));
        }
    }

    mod servers {
        use super::*;

        #[test]
        fn same_queries_by_ipv6() {
            let (manager, request) = (Manager::new(), new_request());
            let id = manager.enqueue(request.clone(), server()).unwrap();

            assert!(Arc::ptr_eq(
                &manager.request(address("::192.0.2.1", 53), id).unwrap(),
                &request
            ));
            assert!(Arc::ptr_eq(
                &manager
                    .request(address("::ffff:192.0.2.1", 53), id)
                    .unwrap(),
                &request
            ));
            assert!(manager.request(address("192.0.2.1", 5353), id).is_none());
            assert!(manager.request(other(), id).is_none());
            assert!(
                manager
                    .enqueue(new_request(), address("192.0.2.1", 5353))
                    .is_some()
            );
        }

        #[test]
        fn same_queries_by_ipv4() {
            let (manager, request) = (Manager::new(), new_request());
            let id = manager
                .enqueue(request.clone(), address("::192.0.2.1", 53))
                .unwrap();
            assert!(Arc::ptr_eq(
                &manager.request(server(), id).unwrap(),
                &request
            ));
            assert!(manager.request(address("2001:db8::1", 53), id).is_none());
        }

        #[test]
        fn loopbacks_are_one_server() {
            let (manager, request) = (Manager::new(), new_request());
            let id = manager
                .enqueue(request.clone(), address("::1", 53))
                .unwrap();

            assert!(Arc::ptr_eq(
                &manager.request(address("127.0.0.1", 53), id).unwrap(),
                &request
            ));
            assert!(manager.remove_request(address("127.0.0.1", 53), id, &request));
            assert!(manager.request(address("::1", 53), id).is_none());
        }

        #[test]
        fn other_loopbacks_are_others() {
            let (manager, request, other_request) = (Manager::new(), new_request(), new_request());
            let id = manager
                .enqueue(request.clone(), address("127.0.0.1", 53))
                .unwrap();
            let other_id = manager
                .enqueue(other_request.clone(), address("127.0.0.53", 53))
                .unwrap();

            assert!(Arc::ptr_eq(
                &manager.request(address("::1", 53), id).unwrap(),
                &request
            ));
            assert!(Arc::ptr_eq(
                &manager
                    .request(address("::127.0.0.53", 53), other_id)
                    .unwrap(),
                &other_request
            ));
            let of_loopback = manager.request(address("::1", 53), other_id);
            assert!(of_loopback.is_none_or(|found| !Arc::ptr_eq(&found, &other_request)));
        }

        #[test]
        fn cookies() {
            let manager = Manager::new();
            let origin = manager.origin(server());
            let cookie = manager.cookie(&origin);
            assert_eq!(cookie.len(), 8);
            assert_eq!(manager.cookie(&origin), cookie);
            assert_eq!(manager.origin(address("::ffff:192.0.2.1", 53)), origin);
            assert_ne!(manager.cookie(&manager.origin(other())), cookie);
            // Another local address has another client cookie.
            let elsewhere = ("192.0.2.200".parse().unwrap(), origin.1);
            assert_ne!(manager.cookie(&elsewhere), cookie);

            let received = [&cookie[..], &[9; 16]].concat();
            manager.set_cookie(&origin, received.clone().into());
            assert_eq!(manager.cookie(&origin), received);
            assert_ne!(manager.cookie(&manager.origin(other())), received);
        }

        #[test]
        fn cookie_misses() {
            let manager = Manager::new();
            let origin = manager.origin(server());
            let ours = manager.cookie(&origin);
            manager.set_cookie(&origin, [&ours[..], &[9; 16]].concat().into());

            assert!(!manager.miss_cookie(&origin));
            assert!(!manager.miss_cookie(&origin));
            assert!(manager.miss_cookie(&origin));
            assert_eq!(manager.cookie(&origin), ours);
        }

        #[test]
        fn extension() {
            let manager = Manager::new();
            let origin = manager.origin(server());
            assert!(!manager.is_extension_refused(&origin));
            manager.refuse_extension(&origin);
            assert!(manager.is_extension_refused(&origin));
            assert!(!manager.is_extension_refused(&manager.origin(other())));
        }

        #[test]
        fn local_address_timeout() {
            let manager = Manager::new();
            let local = manager.origin(server()).0;
            let elsewhere: IpAddr = "192.0.2.200".parse().unwrap();
            let now = Instant::now();
            lock(&manager.local_addresses).insert(server(), (elsewhere, now));
            assert_eq!(manager.origin(server()).0, elsewhere);

            lock(&manager.local_addresses)
                .insert(server(), (elsewhere, now - LOCAL_ADDRESS_TIMEOUT));
            assert_eq!(manager.origin(server()).0, local);
        }
    }
}
