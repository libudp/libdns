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

use crate::utils::buffer::{Reader, check, create_parsing_error};
use bytes::{BufMut, BytesMut};
use std::borrow::Cow;
use std::io;

pub(crate) const ROOT: &str = ".";

const MAX_NAME: usize = 255;
const MAX_LABEL: usize = 63;

const MAX_POINTERS: usize = 127;

/// Encodes a name in the presentation format of RFC 1035, section 5.1: `\.` is a dot inside a label, `\\` a
/// backslash, and `\DDD` the octet with the decimal value `DDD`. Any other octet stands for itself.
pub(crate) fn encode(buf: &mut BytesMut, name: &str) -> io::Result<()> {
    let start = buf.len();
    let result = encode0(buf, name);
    if result.is_err() {
        buf.truncate(start);
    }
    result
}

fn encode0(buf: &mut BytesMut, name: &str) -> io::Result<()> {
    let start = buf.len();
    // The length of the current label is written once the label is complete.
    let mut at = start;
    buf.put_u8(0);
    if name == ROOT || name.is_empty() {
        return Ok(());
    }

    let bytes = name.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = match bytes[index] {
            b'.' => {
                close_label(buf, at, name)?;
                at = buf.len();
                buf.put_u8(0);
                index += 1;
                continue;
            }
            b'\\' => {
                let (byte, length) = unescape(&bytes[index..], name)?;
                index += length;
                byte
            }
            byte => {
                index += 1;
                byte
            }
        };
        buf.put_u8(byte);
        if buf.len() - at - 1 > MAX_LABEL {
            return Err(check(format!(
                "Label must be between 1 and {MAX_LABEL} bytes long! Provided: \"{name}\""
            )));
        }
    }
    // A name without the trailing dot still ends in its last label.
    if buf.len() - at > 1 {
        close_label(buf, at, name)?;
        buf.put_u8(0);
    }
    if buf.len() - start > MAX_NAME {
        return Err(check(format!(
            "Name may not be longer than {MAX_NAME} bytes! Provided: \"{name}\""
        )));
    }
    Ok(())
}

fn close_label(buf: &mut BytesMut, at: usize, name: &str) -> io::Result<()> {
    let length = buf.len() - at - 1;
    if length == 0 {
        return Err(check(format!(
            "Label must be between 1 and {MAX_LABEL} bytes long! Provided: \"{name}\""
        )));
    }
    buf[at] = length as u8;
    Ok(())
}

/// Resolves the escape at the start of `bytes`, returning the octet and the length of the escape.
fn unescape(bytes: &[u8], name: &str) -> io::Result<(u8, usize)> {
    let digits = bytes
        .get(1..4)
        .filter(|digits| digits.iter().all(u8::is_ascii_digit));
    if let Some(digits) = digits {
        let value = digits
            .iter()
            .fold(0, |value, digit| value * 10 + u16::from(digit - b'0'));
        let byte = u8::try_from(value).map_err(|_| {
            check(format!(
                "Escape \\{value} is not a valid octet! Provided: \"{name}\""
            ))
        })?;
        return Ok((byte, 4));
    }
    match bytes.get(1) {
        Some(&byte) => Ok((byte, 2)),
        None => Err(check(format!(
            "Name may not end with a backslash. Provided: \"{name}\""
        ))),
    }
}

pub(crate) fn decode(reader: &mut Reader<'_>) -> io::Result<String> {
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
    // The labels are gathered here first in their wire format, so the name is allocated once at its final size.
    let mut name = [0; MAX_NAME];
    while reader.remaining() > 0 {
        let at = reader.pos;
        let length = usize::from(reader.u8()?);
        if length == 0 {
            if let Some(pos) = resume {
                reader.pos = pos;
            }
            return Ok(present(&name[..size - 1]));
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
            name[start] = length as u8;
            name[start + 1..start + 1 + length].copy_from_slice(label);
            continue;
        }

        if resume.is_none() {
            resume = Some(reader.pos + 1);
        }
        let target = (length & 0x3f) << 8 | usize::from(reader.u8()?);
        // A pointer refers to a prior occurrence of a name, RFC 1035, section 4.1.4.
        if target >= at {
            return Err(create_parsing_error(format!(
                "Pointer {target} does not refer to a prior name"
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

/// Converts the labels in their wire format into the presentation format, escaping what [`encode`] reads back.
fn present(labels: &[u8]) -> String {
    let width = |byte: u8| match byte {
        b'.' | b'\\' => 2,
        0x21..=0x7e => 1,
        _ => 4,
    };
    let mut size = 0;
    let mut index = 0;
    while index < labels.len() {
        let length = usize::from(labels[index]);
        size += labels[index + 1..index + 1 + length]
            .iter()
            .map(|&byte| width(byte))
            .sum::<usize>()
            + 1;
        index += 1 + length;
    }

    let mut name = String::with_capacity(size);
    let mut index = 0;
    while index < labels.len() {
        let length = usize::from(labels[index]);
        for &byte in &labels[index + 1..index + 1 + length] {
            match width(byte) {
                1 => name.push(char::from(byte)),
                2 => {
                    name.push('\\');
                    name.push(char::from(byte));
                }
                _ => {
                    name.push('\\');
                    name.push(char::from(b'0' + byte / 100));
                    name.push(char::from(b'0' + byte / 10 % 10));
                    name.push(char::from(b'0' + byte % 10));
                }
            }
        }
        name.push('.');
        index += 1 + length;
    }
    name
}

/// Whether the dot at `index` of a name ends a label, rather than being escaped inside one.
fn is_separator(name: &str, index: usize) -> bool {
    name.as_bytes().get(index) == Some(&b'.')
        && name.as_bytes()[..index]
            .iter()
            .rev()
            .take_while(|&&byte| byte == b'\\')
            .count()
            % 2
            == 0
}

fn strip_root(name: &str) -> &str {
    match name.len().checked_sub(1) {
        Some(last) if is_separator(name, last) => &name[..last],
        _ => name,
    }
}

/// Lowercases the name for comparisons. Only ASCII letters are folded, RFC 4343, section 3.
pub(crate) fn normalize(name: &str) -> Cow<'_, str> {
    let name = strip_root(name);
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

/// Whether both are the same name, compared like [`normalize`] without lowercasing a copy.
pub(crate) fn eq_ignore_case(first: &str, second: &str) -> bool {
    strip_root(first).eq_ignore_ascii_case(strip_root(second))
}

pub(crate) fn is_subdomain(name: &str, domain: &str) -> bool {
    let (name, domain) = (strip_root(name), strip_root(domain));
    let Some(split) = name.len().checked_sub(domain.len()) else {
        return false;
    };
    domain.is_empty()
        || name.as_bytes()[split..].eq_ignore_ascii_case(domain.as_bytes())
            && (split == 0 || is_separator(name, split - 1))
}

pub(crate) fn qualified(name: &str) -> String {
    let name = strip_root(name);
    let mut qualified = String::with_capacity(name.len() + 1);
    qualified.push_str(name);
    qualified.make_ascii_lowercase();
    qualified.push('.');
    qualified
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
            let cases: [(&[u8], &str); 2] = [
                (b"\x03www\x07example\x03com\x00", "www.example.com."),
                (&[0], "."),
            ];
            for (bytes, expected) in cases {
                assert_eq!(expected, decoded(bytes).unwrap(), "{bytes:?}");
            }
        }

        #[test]
        fn escapes() {
            let cases: [(&[u8], &str); 4] = [
                (b"\x0bwww.example\x03com\x00", "www\\.example.com."),
                (b"\x03a\\b\x00", "a\\\\b."),
                (b"\x01\xff\x03com\x00", "\\255.com."),
                (b"\x03a\x00b\x02 c\x00", "a\\000b.\\032c."),
            ];
            for (bytes, expected) in cases {
                assert_eq!(expected, decoded(bytes).unwrap(), "{bytes:?}");
                assert_eq!(bytes, encoded(expected).unwrap(), "{expected:?}");
            }
            assert_ne!(
                decoded(b"\x01\xff\x00").unwrap(),
                decoded(b"\x01\xfe\x00").unwrap()
            );
            assert_eq!(b"\x01a\x00".to_vec(), encoded("\\a").unwrap());
            assert_eq!(b"\x01a\x00".to_vec(), encoded("\\097.").unwrap());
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

            let names = ["a..b", ".a", "a\\", "a\\256.com"];
            for name in names {
                assert!(encoded(name).is_err(), "{name:?}");
            }
            assert!(encoded(&"a".repeat(64)).is_err());
            assert!(encoded(&"\\.".repeat(64)).is_err());

            let wire: [&[u8]; 10] = [
                &[],
                &[0xc0, 0x00],
                &[0xc0, 0x02, 0xc0, 0x00],
                &[0xc0, 0x09],
                &[0xc0],
                b"\x03ab",
                b"\x03abc",
                &[0x80, 0x00],
                b"\xc0\x02\x01a\x00",
                &long_label,
            ];
            for bytes in wire {
                assert!(decoded(bytes).is_err(), "{bytes:?}");
            }
        }

        #[test]
        fn null_octet() {
            assert_eq!(b"\x03a\x00b\x00".to_vec(), encoded("a\0b").unwrap());
        }
    }

    #[test]
    fn ascii_folding() {
        assert_eq!("www.example.com", normalize("WWW.Example.COM."));
        assert_eq!("\u{212a}a.com", normalize("\u{212a}A.com"));
        assert_ne!(normalize("\u{212a}a.com"), normalize("ka.com"));
        assert_eq!("bücher.", qualified("BüCHER"));
        assert_eq!("a\\.", normalize("a\\."));
        assert!(eq_ignore_case("WWW.Example.COM.", "www.example.com"));
        assert!(!eq_ignore_case("\u{212a}a.com", "ka.com"));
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
            ("www\\.example.com.", "example.com.", false),
            ("a\\\\.example.com.", "example.com.", true),
            ("www.BüCHER.de.", "bücher.de", true),
            ("example.com.", "www.example.com.", false),
        ];
        for (name, zone, expected) in cases {
            assert_eq!(expected, is_subdomain(name, zone), "{name} {zone}");
        }
    }
}
