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

use crate::utils::buffer::{Reader, check, create_parsing_error};
use bytes::{BufMut, BytesMut};
use std::borrow::Cow;
use std::io;

pub(crate) const ROOT: &str = ".";

const MAX_NAME: usize = 255;
const MAX_LABEL: usize = 63;

const MAX_POINTERS: usize = 127;

pub(crate) fn encode(buf: &mut BytesMut, name: &str) -> io::Result<()> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        buf.put_u8(0);
        return Ok(());
    }
    encode0(buf, name)
}

fn encode0(buf: &mut BytesMut, name: &str) -> io::Result<()> {
    let mut size = 1;
    for label in name.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err(check(format!(
                "Provided label must be between 1 and {MAX_LABEL} bytes: \"{label}\""
            )));
        } else if label.contains('\0') {
            return Err(check(format!(
                "label may not contain null bytes: \"{label}\""
            )));
        }
        size += 1 + label.len();
        if size > MAX_NAME {
            return Err(check(format!(
                "name may not exceed {MAX_NAME} bytes: \"{name}\""
            )));
        }
    }

    for label in name.split('.') {
        buf.put_u8(label.len() as u8);
        buf.put_slice(label.as_bytes());
    }
    buf.put_u8(0);
    Ok(())
}

pub(crate) fn decode(reader: &mut Reader<'_>) -> io::Result<String> {
    if reader.remaining() == 0 {
        return Ok(ROOT.to_owned());
    }
    let name = decode0(reader)?;
    Ok(if name.is_empty() {
        ROOT.to_owned()
    } else {
        name
    })
}

fn decode0(reader: &mut Reader<'_>) -> io::Result<String> {
    let mut resume = None;
    let mut references = 0;
    let mut size = 1;
    // The labels are gathered here first, so the name is allocated once at its final size.
    let mut name = [0; MAX_NAME];
    while reader.remaining() > 0 {
        let length = usize::from(reader.u8()?);
        if length == 0 {
            if let Some(pos) = resume {
                reader.pos = pos;
            }
            return Ok(String::from_utf8_lossy(&name[..size - 1]).into_owned());
        } else if length & 0xc0 != 0xc0 {
            let label = reader.take(length)?;
            if length > MAX_LABEL {
                return Err(create_parsing_error(format!(
                    "Label of {length} bytes exceeds the limit of {MAX_LABEL}!"
                )));
            }
            let start = size - 1;
            size += 1 + length;
            if size > MAX_NAME {
                return Err(create_parsing_error(format!(
                    "Name may not exceed {MAX_NAME} bytes"
                )));
            }
            name[start..start + length].copy_from_slice(label);
            name[start + length] = b'.';
            continue;
        }

        if resume.is_none() {
            resume = Some(reader.pos + 1);
        }
        let target = (length & 0x3f) << 8 | usize::from(reader.u8()?);
        if target >= reader.buf.len() {
            return Err(create_parsing_error(format!(
                "Pointer {target} is out of range"
            )));
        }
        reader.pos = target;

        references += 1;
        if references > MAX_POINTERS {
            return Err(create_parsing_error(format!(
                "Name may not have more than {MAX_POINTERS} pointers"
            )));
        }
    }
    Err(create_parsing_error(
        "Cannot decode a name from incomplete data",
    ))
}

pub(crate) fn normalize(name: &str) -> Cow<'_, str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name
        .bytes()
        .all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase())
    {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(name.to_lowercase())
    }
}

pub(crate) fn is_subdomain(name: &str, domain: &str) -> bool {
    let (name, domain) = (normalize(name), normalize(domain));
    domain.is_empty()
        || name == domain
        || name
            .strip_suffix(&*domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

pub(crate) fn qualified(name: &str) -> String {
    let name = name.to_lowercase();
    if name.ends_with('.') {
        name
    } else {
        name + "."
    }
}

pub(crate) fn randomize_case(name: &str) -> String {
    let mut casing = name.as_bytes().to_vec();
    let mut start = 0;
    while start < name.len() {
        let end = name[start..]
            .find('.')
            .map_or(name.len(), |dot| start + dot);
        // Don't touch labels that carry punycode, so they stay valid for the IDNA conversion.
        let is_punycode = name[start..end]
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"));
        if !is_punycode {
            for byte in &mut casing[start..end] {
                if byte.is_ascii_alphabetic() && rand::random::<bool>() {
                    // Toggle the case bit.
                    *byte ^= 0x20;
                }
            }
        }
        start = end + 1;
    }
    String::from_utf8(casing).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn encoded(name: &str) -> io::Result<Vec<u8>> {
        let mut buf = BytesMut::new();
        encode(&mut buf, name).map(|_| buf.to_vec())
    }

    fn decoded(bytes: &[u8]) -> io::Result<String> {
        decode(&mut Reader::new(bytes))
    }

    mod casing {
        use super::*;

        #[test]
        fn random() {
            let name = "abcdefghijklmnopqrstuvwxyz.xn--bcher-kva.example-1.com.";
            let mut seen = HashSet::new();
            for _ in 0..16 {
                let casing = randomize_case(name);
                assert!(casing.eq_ignore_ascii_case(name));
                assert!(casing.contains("xn--bcher-kva"));
                seen.insert(casing);
            }
            assert!(seen.len() > 1);
        }

        #[test]
        fn ascii_only() {
            for _ in 0..16 {
                assert_eq!(8, randomize_case("1-2.3_4.").len());
                let idn = randomize_case("bücher.example");
                assert_eq!("bücher.example".to_lowercase(), idn.to_lowercase());
                assert!(idn.starts_with(['b', 'B']));
            }
            for (name, expected) in [("", ""), (".", ".")] {
                assert_eq!(expected, randomize_case(name));
            }
        }
    }

    mod wire {
        use super::*;

        #[test]
        fn encoding() {
            let cases: [(&str, &[u8]); 4] = [
                ("www.example.com", b"\x03www\x07example\x03com\x00"),
                ("www.example.com.", b"\x03www\x07example\x03com\x00"),
                (".", &[0]),
                ("", &[0]),
            ];
            for (name, expected) in cases {
                assert_eq!(expected, encoded(name).unwrap(), "{name:?}");
            }
        }

        #[test]
        fn decoding() {
            let cases: [(&[u8], &str); 3] = [
                (b"\x03www\x07example\x03com\x00", "www.example.com."),
                (&[0], "."),
                (&[], "."),
            ];
            for (bytes, expected) in cases {
                assert_eq!(expected, decoded(bytes).unwrap(), "{bytes:?}");
            }
        }

        #[test]
        fn longest_name() {
            let longest = format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(61)
            );
            assert_eq!(255, encoded(&longest).unwrap().len());
            assert!(encoded(&vec!["a".repeat(63); 4].join(".")).is_err());
        }

        #[test]
        fn pointer() {
            let bytes = b"\x07example\x03com\x00\x03www\xc0\x00\x2a";
            let mut reader = Reader::new(bytes);
            reader.pos = 13;
            assert_eq!("www.example.com.", decode(&mut reader).unwrap());
            assert_eq!(19, reader.pos);
        }

        #[test]
        fn rejected() {
            let mut long_label = vec![64];
            long_label.extend([b'a'; 64]);
            long_label.push(0);

            let names = ["a..b", ".a", "a\0b"];
            for name in names {
                assert!(encoded(name).is_err(), "{name:?}");
            }
            assert!(encoded(&"a".repeat(64)).is_err());

            let wire: [&[u8]; 8] = [
                &[0xc0, 0x00],
                &[0xc0, 0x02, 0xc0, 0x00],
                &[0xc0, 0x09],
                &[0xc0],
                b"\x03ab",
                b"\x03abc",
                &[0x80, 0x00],
                &long_label,
            ];
            for bytes in wire {
                assert!(decoded(bytes).is_err(), "{bytes:?}");
            }
        }
    }

    #[test]
    fn subdomains() {
        let cases = [
            ("example.com.", "example.com.", true),
            ("www.example.com.", "example.com.", true),
            ("WWW.Example.com", "example.com.", true),
            ("badexample.com.", "example.com.", false),
            ("example.org.", "example.com.", false),
            ("com.", "example.com.", false),
            ("www.example.com.", ".", true),
            (".", ".", true),
        ];
        for (name, zone, expected) in cases {
            assert_eq!(expected, is_subdomain(name, zone), "{name} {zone}");
        }
    }
}
