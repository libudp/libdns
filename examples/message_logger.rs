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

use libudp::requests::sockactions::SocketAction;
use libudp_dns::entities::{Question, ResponseCode};
use libudp_dns::{ConnectionListener, DefaultOriginManagerBuilder, Work};
use std::net::SocketAddr;
use std::sync::Arc;
use std::{env, io};

// The listeners are shared between the threads of the resolver, so this one is passed in an Arc
struct MessageLoggerExample;

impl ConnectionListener for MessageLoggerExample {
    // This overrides the method called write in the ConnectionListener trait
    // Your IDE (such as RustRover) can automatically generate this override for you, by simply typing
    // "write" and auto-completing it!
    fn write(&self, work: &mut dyn Work, question: &mut Question) {
        // The name is the host that is looked up, and the type is the record that is asked for, such as A or AAAA
        println!("[query] {} {:?}", question.name(), question.record_type());
        // Every method has to pass the event on to the next listener, otherwise the query is never sent
        work.write(question);
    }

    // Gets called once the query was written to the socket of the address, or failed to be written
    fn on_request(&self, work: &mut dyn Work, address: SocketAddr, result: Result<(), &io::Error>) {
        match result {
            Ok(()) => println!("[sent] {address}"),
            Err(error) => println!("The query could not be sent to {address}: {error}"),
        }
        work.on_request(address, result);
    }

    // Gets called once the lookup has found its records
    fn on_success(&self, work: &mut dyn Work) {
        println!("Successfully resolved!");
        work.on_success();
    }

    // Gets called when the query failed, for example because the server did not answer in time
    fn on_failure(&self, work: &mut dyn Work, cause: &io::Error) {
        println!("Encountered I/O error: {cause}");
        work.on_failure(cause);
    }

    // Gets called when the server answered with an error code, such as NXDOMAIN for a host that does not exist
    fn on_error_response(&self, work: &mut dyn Work, code: ResponseCode) {
        println!("Received response with code {code:?}");
        work.on_error_response(code);
    }
}

fn main() -> io::Result<()> {
    // The host to look up, it can be provided from the command line
    let host = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("example.com"));

    // To start the resolver, you have to use the DefaultOriginManagerBuilder.
    let manager = DefaultOriginManagerBuilder::new()
        // On this builder, you are adding all your listeners and configuration
        .add_connection_listener(Arc::new(MessageLoggerExample))
        // Once you're done configuring your resolver, call build to bind the sockets and start it.
        .build()?;

    // retrieve_all_by_name(...) creates a LookupAction, the lookup starts right away
    // complete() blocks the main thread until the lookup is done and returns its result
    println!(
        "{host} = {:?}",
        manager.retrieve_all_by_name(&host).complete()
    );

    // The sockets are closed and the caches are cleared
    manager.shutdown_now();
    Ok(())
}
