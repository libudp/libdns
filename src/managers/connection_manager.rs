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

use crate::interactions::request::Request;
use crate::utils::lock::lock;
use bytes::Bytes;
use rand::seq::SliceRandom;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

pub(crate) const CLIENT_COOKIE_LENGTH: usize = 8;

pub(crate) struct ConnectionManager {
    connections: Mutex<HashMap<SocketAddr, Arc<Mutex<Connection>>>>,
    cookies: Mutex<HashMap<SocketAddr, Bytes>>,
}

impl ConnectionManager {
    pub(crate) fn new() -> Self {
        Self {
            connections: Mutex::new(HashMap::new()),
            cookies: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn enqueue(&self, request: Arc<Request>, address: SocketAddr) -> Option<u16> {
        let connection = self.connection(address);
        let mut connection = lock(&connection);
        // None means that we couldn't reserve an id to use. In this case return early and not store the
        // request in the map.
        let id = connection.provider.poll()?;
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
        connection.provider.offer(id);
        true
    }

    pub(crate) fn cookie(&self, address: SocketAddr) -> Bytes {
        let mut cookies = lock(&self.cookies);
        cookies
            .entry(canonical(address))
            .or_insert_with(|| {
                let mut cookie = [0; CLIENT_COOKIE_LENGTH];
                rand::fill(&mut cookie);
                Bytes::copy_from_slice(&cookie)
            })
            .clone()
    }

    pub(crate) fn set_cookie(&self, address: SocketAddr, cookie: Bytes) {
        lock(&self.cookies).insert(canonical(address), cookie);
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
    provider: PacketProvider,
    requests: HashMap<u16, Arc<Request>>,
}

impl Connection {
    fn new() -> Self {
        Self {
            provider: PacketProvider::new(),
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

const CAPACITY: usize = 1 << 16;
const BUCKETS: usize = 4;
const BUCKET_SIZE: usize = CAPACITY / BUCKETS;
const THRESHOLD: usize = 500;

pub(crate) struct PacketProvider {
    ranges: [Option<Range>; BUCKETS],
}

impl PacketProvider {
    pub(crate) fn new() -> Self {
        let mut ranges = [None, None, None, None];
        ranges[0] = Some(Range::new(BUCKET_SIZE, 0));
        Self { ranges }
    }

    pub(crate) fn poll(&mut self) -> Option<u16> {
        let mut free = None;
        for (index, range) in self.ranges.iter_mut().enumerate() {
            match range {
                Some(range) => {
                    if let Some(id) = range.poll() {
                        return Some(id);
                    }
                }
                None if free.is_none() || rand::random_bool(0.5) => free = Some(index),
                None => {}
            }
        }

        let index = free?;
        self.ranges[index]
            .insert(Range::new(BUCKET_SIZE, index * BUCKET_SIZE))
            .poll()
    }

    pub(crate) fn offer(&mut self, id: u16) {
        let index = usize::from(id) / BUCKET_SIZE;
        let mut has_remaining = false;
        for (other, range) in self.ranges.iter().enumerate() {
            if other != index && range.as_ref().is_some_and(|range| range.count > THRESHOLD) {
                has_remaining = true;
            }
        }
        let Some(range) = self.ranges[index].as_mut() else {
            return;
        };
        range.offer(id);
        if range.count == range.elements.len() && has_remaining {
            self.ranges[index] = None;
        }
    }
}

struct Range {
    elements: Vec<u16>,
    count: usize,
}

impl Range {
    fn new(size: usize, offset: usize) -> Self {
        let mut elements: Vec<u16> = (offset..offset + size).map(|id| id as u16).collect();
        elements.shuffle(&mut rand::rng());
        Self {
            elements,
            count: size,
        }
    }

    fn poll(&mut self) -> Option<u16> {
        self.count = self.count.checked_sub(1)?;
        Some(self.elements[self.count])
    }

    fn offer(&mut self, id: u16) {
        let position = rand::random_range(0..=self.count);
        self.elements[self.count] = self.elements[position];
        self.elements[position] = id;
        self.count += 1;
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
            let cookie = manager.cookie(server());
            assert_eq!(cookie.len(), 8);
            assert_eq!(manager.cookie(server()), cookie);
            assert_eq!(manager.cookie(address("::ffff:192.0.2.1", 53)), cookie);
            assert_ne!(manager.cookie(other()), cookie);

            let received = [&cookie[..], &[9; 16]].concat();
            manager.set_cookie(server(), received.clone().into());
            assert_eq!(manager.cookie(server()), received);
            assert_ne!(manager.cookie(other()), received);
        }
    }

    mod provider {
        use super::*;

        #[test]
        fn every_id() {
            let mut provider = PacketProvider::new();
            let ids: Vec<u16> = (0..CAPACITY).map(|_| provider.poll().unwrap()).collect();
            assert_eq!(ids.iter().collect::<HashSet<_>>().len(), CAPACITY);
            assert_eq!(provider.poll(), None);
        }

        #[test]
        fn id_order() {
            let mut provider = PacketProvider::new();
            let ids: Vec<u16> = (0..100).map(|_| provider.poll().unwrap()).collect();
            let mut ascending = ids.clone();
            ascending.sort_unstable();
            let descending: Vec<u16> = ascending.iter().rev().copied().collect();
            assert_ne!(ids, ascending);
            assert_ne!(ids, descending);
        }

        #[test]
        fn id_again() {
            let mut provider = PacketProvider::new();
            let ids: Vec<u16> = (0..CAPACITY).map(|_| provider.poll().unwrap()).collect();
            provider.offer(ids[1234]);
            assert_eq!(provider.poll(), Some(ids[1234]));
            assert_eq!(provider.poll(), None);
        }

        #[test]
        fn reshuffle() {
            let mut provider = PacketProvider::new();
            let first: Vec<u16> = (0..CAPACITY).map(|_| provider.poll().unwrap()).collect();
            for &id in &first {
                provider.offer(id);
            }
            let second: Vec<u16> = (0..CAPACITY).map(|_| provider.poll().unwrap()).collect();
            assert_eq!(
                first.iter().collect::<HashSet<_>>(),
                second.iter().collect::<HashSet<_>>()
            );
            assert_ne!(first, second);
        }

        #[test]
        fn bucket_drop() {
            let mut provider = PacketProvider::new();
            let ids: Vec<u16> = (0..BUCKET_SIZE + 1000)
                .map(|_| provider.poll().unwrap())
                .collect();
            assert_eq!(provider.ranges.iter().flatten().count(), 2);

            for &id in ids.iter().filter(|&&id| usize::from(id) < BUCKET_SIZE) {
                provider.offer(id);
            }
            assert_eq!(provider.ranges.iter().flatten().count(), 1);
        }
    }
}
