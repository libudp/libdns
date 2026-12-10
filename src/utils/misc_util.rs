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

use crate::utils::buffer::check;
use std::io;

const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

/// Whether the provided name is a valid host name, as defined in RFC 1123.
pub fn is_valid_hostname(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.split('.').all(|label| {
            (1..=MAX_LABEL).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Translates a host name from Unicode to ASCII Compatible Encoding (ACE).
///
/// # Errors
///
/// Returns an error if the result is not a valid host name.
pub fn to_ascii_hostname(name: &str) -> io::Result<String> {
    let ascii = idna::domain_to_ascii(name).map_err(|error| {
        check(format!(
            "Provided host name {name:?} is not valid: {error:?}"
        ))
    })?;
    if !is_valid_hostname(&ascii) {
        return Err(check(format!("Provided host name {name:?} is not valid")));
    }
    Ok(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames() {
        let long_label = format!("{}.com", "a".repeat(64));
        let long_name = vec!["a".repeat(60); 5].join(".");
        let cases = [
            ("example.com", true),
            ("example.com.", true),
            ("localhost", true),
            ("3com.com", true),
            ("a-b.example", true),
            ("xn--bcher-kva.example", true),
            ("EXAMPLE.COM", true),
            ("", false),
            (".", false),
            (".example.com", false),
            ("example..com", false),
            ("-example.com", false),
            ("example-.com", false),
            ("exa_mple.com", false),
            ("exa mple.com", false),
            ("b\u{fc}cher.example", false),
            (long_label.as_str(), false),
            (long_name.as_str(), false),
        ];
        for (name, expected) in cases {
            assert_eq!(expected, is_valid_hostname(name), "{name:?}");
        }
    }

    #[test]
    fn ascii_conversion() {
        let cases = [
            ("b\u{fc}cher.example", Some("xn--bcher-kva.example")),
            ("Example.COM", Some("example.com")),
            ("exa_mple.com", None),
            ("", None),
        ];
        for (name, expected) in cases {
            assert_eq!(
                expected,
                to_ascii_hostname(name).ok().as_deref(),
                "{name:?}"
            );
        }
    }
}
