# libdns

libdns is a series of utilities for [libudp](https://github.com/libudp/libudp) to assist with DNS.

## Installation

Add the library to your `Cargo.toml`:

```toml
[dependencies]
libudp-dns = "$version" # replace $version with the latest version
libudp = "0.6" # required for the SocketAction of the lookups
```

The minimum Rust version supported by libdns is Rust 1.86.

## Getting started

There is an [example](examples) to introduce you to libdns.

Every resolver implemented by libdns starts out using the `DefaultOriginManagerBuilder`. The builder provides a set of
settings for the sockets, the caches, the lookups and the hooks it wants to use:

* `set_lookup_config` - Choose the name servers, the search domains and the options to start from, which is the
  `resolv.conf` of the system by default
* `set_local_address` and `set_tcp_enabled` - Choose the address the sockets are bound to, and whether a query that was
  cut off falls back to TCP
* `set_default_timeout`, `set_request_timeout_retry` and `set_max_query_count` - Choose how long a query may take,
  whether a timed out query is asked again over TCP, and how many queries a single lookup may send
* `set_attempts` - Choose how many times the name servers are asked before a query fails
* `set_lookup_policy`, `set_socket_policy` and `set_socket_count` - Choose which IP versions are looked up and
  preferred, whether the lookups share sockets or bind their own, and how many sockets they share
* `set_tcp_idle_timeout` - Choose how long an unused TCP connection is kept open to be used again
* `set_address_cache`, `set_cname_cache` and `set_origin_cache` - Choose the caches of the results, or
  `set_required_range`, `set_error_cache_expiry` and `set_failure_cache_expiry` to choose how long the default ones
  keep the results, the negative answers and the other failures
* `set_search` and `set_ndots` - Choose the search domains, and how many dots a name needs to be asked as it is first
* `set_deep_lookup_enabled`, `set_early_enabled` and `set_merge_limit` - Choose whether the servers may look up
  recursively, whether a lookup completes with the preferred IP version, and how many equal queries are asked once
* `set_max_buffer_size`, `set_extension_enabled` and `set_casing_checks_enabled` - Choose the size of the packets that
  are read, whether the EDNS record is sent, and whether the case of the names is randomized and checked
* `set_event_pool`, `set_element_provider` and `set_origin_provider` - Choose the thread pool of the sockets, the source
  of the hosts, and the source of the name servers
* `add_connection_listener` and `set_proxy` - Choose the listeners that follow every query, and the servers every query
  is sent to

Here are some possible use-cases:

### Example: Lookup

Simply resolving a host name. Making use of `DefaultOriginManagerBuilder`, the intended entry point for every
resolver.

Resolving every address of a host:

```rust
fn main() -> io::Result<()> {
    // On this builder, you are adding all your listeners and configuration
    let manager = DefaultOriginManagerBuilder::new().build()?;

    // retrieve_all_by_name(...) returns a LookupAction, complete() waits for its result
    let addresses = manager.retrieve_all_by_name("example.com").complete();
    println!("example.com = {:?}", addresses);

    // The sockets are closed and the caches are cleared
    manager.shutdown_now();
    Ok(())
}
```

You can also ask for the first address with `retrieve_by_name`, for a type of record with `retrieve_records`, or for the
answer of a single server with `request`.

### Example: Connection Logging

Simply logging the queries to the console. Making use of the same `DefaultOriginManagerBuilder`, this time adding a
`ConnectionListener`.

Starting your resolver and attaching a listener:

```rust
struct MessageLoggerExample;

impl ConnectionListener for MessageLoggerExample {
    // Gets called before a query is sent
    fn write(&self, work: &mut dyn Work, question: &mut Question) {
        println!("[query] {} {:?}", question.name(), question.record_type());
        // Every method has to pass the event on to the next listener
        work.write(question);
    }

    // Gets called once a lookup has found its records
    fn on_success(&self, work: &mut dyn Work) {
        println!("Successfully resolved!");
        work.on_success();
    }
}

fn main() -> io::Result<()> {
    let manager = DefaultOriginManagerBuilder::new()
        .add_connection_listener(Arc::new(MessageLoggerExample))
        .build()?;

    println!("{:?}", manager.retrieve_all_by_name("example.com").complete());
    manager.shutdown_now();
    Ok(())
}
```

You can find a more thorough example with the [MessageLoggerExample](examples/message_logger.rs) struct.