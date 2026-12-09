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

Every resolver implemented by libdns starts out using the `DefaultOriginManagerBuilder`. The builder provides a set of
settings for the sockets, the caches, the lookups and the hooks it wants to use:

* `set_lookup_config` - Choose the name servers, the search domains and the options to start from, which is the
  `resolv.conf` of the system by default
* `set_default_timeout` and `set_max_query_count` - Choose how long a query may take, and how many queries a single
  lookup may send
* `set_lookup_policy` - Choose which IP versions are looked up and preferred
* `set_address_cache` - Choose the cache of the results, or `set_required_range` and `set_error_cache_expiry` to
  choose how long the default one keeps them
* `set_search` and `set_ndots` - Choose the search domains, and how many dots a name needs to be asked as it is first
* `set_deep_lookup_enabled` - Choose whether the servers may look up recursively
* `set_max_buffer_size` and `set_extension_enabled` - Choose the size of the packets that are read, and whether the EDNS
  record is sent
* `set_event_pool`, `set_element_provider` and `set_origin_provider` - Choose the thread pool of the sockets, the source
  of the hosts, and the source of the name servers

Here are some possible use-cases:

### Example: Lookup

Simply resolving a host name. Making use of `DefaultOriginManagerBuilder`, the intended entry point for every
resolver.

Resolving every address of a host:

```rust
fn main() -> io::Result<()> {
    // On this builder, you are adding all your configuration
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