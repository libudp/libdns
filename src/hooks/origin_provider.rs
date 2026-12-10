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

use crate::entities::inet_socket_address::InetSocketAddress;
use crate::utils::config::lookup_config::LookupConfig;
use rand::seq::SliceRandom;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Provides the origins that should be asked for a name.
pub trait OriginProvider: Send + Sync {
    /// Creates a list of all origins that should be asked for the given name, in the order they are asked.
    fn elements_by_name(&self, name: &str) -> Vec<InetSocketAddress>;

    /// Creates a list of all origins of this provider, in the order they are asked.
    fn elements(&self) -> Vec<InetSocketAddress>;
}

/// The order in which the origins of a [`DefaultOriginProvider`] are asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum OriginOrder {
    /// Always start with the first origin.
    #[default]
    Sequential,
    /// Start with the next origin on every lookup.
    Rotational,
    /// Use a random order on every lookup.
    Shuffled,
}

/// Implementation of [`OriginProvider`] which uses the same origins for every name.
pub struct DefaultOriginProvider {
    origins: Vec<InetSocketAddress>,
    order: OriginOrder,
    next: AtomicUsize,
}

impl DefaultOriginProvider {
    /// Creates a [`DefaultOriginProvider`] with the origins and the `rotate` option of the provided config.
    pub fn new(config: &LookupConfig) -> Self {
        let order = if config.rotate {
            OriginOrder::Rotational
        } else {
            OriginOrder::Sequential
        };
        Self::with_order(
            config
                .origins
                .iter()
                .copied()
                .map(InetSocketAddress::from)
                .collect(),
            order,
        )
    }

    /// Creates a [`DefaultOriginProvider`] with the provided origins and order.
    pub fn with_order(origins: Vec<InetSocketAddress>, order: OriginOrder) -> Self {
        Self {
            origins,
            order,
            next: AtomicUsize::new(0),
        }
    }

    /// The [`OriginOrder`] used by this provider.
    pub fn order(&self) -> OriginOrder {
        self.order
    }

    /// Sets the [`OriginOrder`] that should be used by this provider.
    pub fn set_order(mut self, order: OriginOrder) -> Self {
        self.order = order;
        self
    }

    /// Creates a [`DefaultOriginProvider`] from the [`LookupConfig`] of the system.
    pub fn system() -> Self {
        Self::new(&LookupConfig::system())
    }
}

impl OriginProvider for DefaultOriginProvider {
    fn elements_by_name(&self, _name: &str) -> Vec<InetSocketAddress> {
        self.elements()
    }

    fn elements(&self) -> Vec<InetSocketAddress> {
        let mut origins = self.origins.clone();
        match self.order {
            OriginOrder::Sequential => {}
            OriginOrder::Rotational if !origins.is_empty() => {
                let start = self.next.fetch_add(1, Ordering::Relaxed) % origins.len();
                origins.rotate_left(start);
            }
            OriginOrder::Rotational => {}
            OriginOrder::Shuffled => origins.shuffle(&mut rand::rng()),
        }
        origins
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(rotate: bool) -> LookupConfig {
        LookupConfig {
            origins: vec![
                "192.0.2.1:53".parse().unwrap(),
                "192.0.2.2:53".parse().unwrap(),
                "[2001:db8::3]:53".parse().unwrap(),
            ],
            rotate,
            ..LookupConfig::default()
        }
    }

    fn ports(origins: &[InetSocketAddress]) -> Vec<String> {
        origins.iter().map(|origin| origin.to_string()).collect()
    }

    #[test]
    fn provides_in_order() {
        let provider = DefaultOriginProvider::new(&config(false));
        let expected = provider.elements();
        assert_eq!(expected.len(), 3);
        assert_eq!(
            ports(&provider.elements_by_name("example.com.")),
            ports(&expected)
        );
        assert_eq!(ports(&provider.elements()), ports(&expected));
    }

    #[test]
    fn rotates() {
        let provider = DefaultOriginProvider::new(&config(true));
        let first = provider.elements();
        let second = provider.elements();
        let third = provider.elements();
        let fourth = provider.elements();

        assert_eq!(
            ports(&second),
            ports(&[first[1].clone(), first[2].clone(), first[0].clone()])
        );
        assert_eq!(
            ports(&third),
            ports(&[first[2].clone(), first[0].clone(), first[1].clone()])
        );
        assert_eq!(ports(&fourth), ports(&first));
    }

    #[test]
    fn order_from_rotate_option() {
        assert_eq!(
            DefaultOriginProvider::new(&config(false)).order(),
            OriginOrder::Sequential
        );
        assert_eq!(
            DefaultOriginProvider::new(&config(true)).order(),
            OriginOrder::Rotational
        );
    }

    #[test]
    fn shuffles_keeping_all() {
        let origins: Vec<InetSocketAddress> = (1..=20u8)
            .map(|last| format!("192.0.2.{last}:53").parse().unwrap())
            .collect();
        let provider = DefaultOriginProvider::with_order(origins.clone(), OriginOrder::Shuffled);
        let shuffled = provider.elements();
        let mut sorted = ports(&shuffled);
        sorted.sort();
        let mut expected = ports(&origins);
        expected.sort();
        assert_eq!(sorted, expected);
        let differs = (0..20).any(|_| ports(&provider.elements()) != ports(&origins));
        assert!(differs);
    }
}
