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

use crate::entities::{ClassCode, Extension, RData, Record, RecordType, ResponseCode};
use crate::utils::buffer::{Reader, check, create_parsing_error};
use crate::utils::name;
use bytes::{BufMut, Bytes, BytesMut};
use std::io;

const MAX_RECORD_COUNT: u16 = 4096;

/// The flags of a message header, RFC 1035, section 4.1.1, and RFC 4035, section 3.2.
mod flag {
    pub(super) const RESPONSE: u16 = 1 << 15;
    pub(super) const AUTHORITATIVE: u16 = 1 << 10;
    pub(super) const TRUNCATED: u16 = 1 << 9;
    pub(super) const DEEP_LOOKUP: u16 = 1 << 8;
    pub(super) const DEEP_LOOKUP_AVAILABLE: u16 = 1 << 7;
    pub(super) const AUTHENTIC_DATA: u16 = 1 << 5;
    pub(super) const CHECKING_DISABLED: u16 = 1 << 4;
}

/// The opcode has 4 bits, which come after the flag of the response.
const OPCODE_SHIFT: u16 = 11;
/// The header has the lower 4 bits of the response code, the OPT record has the upper 8 bits.
const RESPONSE_CODE_MASK: u16 = 0xf;
const EXTENDED_RESPONSE_CODE_SHIFT: u16 = 4;

/// The question of a [`Message`]: the name, the type and the class that are asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub(crate) name: String,
    pub(crate) rrtype: RecordType,
    pub(crate) rrclass: ClassCode,
}

impl Question {
    /// Creates a question for the provided name, type and class.
    pub fn new(name: impl Into<String>, record_type: RecordType, class_code: ClassCode) -> Self {
        Self {
            name: name.into(),
            rrtype: record_type,
            rrclass: class_code,
        }
    }

    /// The name that is asked for.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The type that is asked for.
    pub fn record_type(&self) -> RecordType {
        self.rrtype
    }

    /// The class that is asked for.
    pub fn class_code(&self) -> ClassCode {
        self.rrclass
    }

    /// Sets the name that is asked for.
    pub fn set_name(&mut self, name: impl Into<String>) -> &mut Self {
        self.name = name.into();
        self
    }

    /// Sets the type that is asked for.
    pub fn set_record_type(&mut self, record_type: RecordType) -> &mut Self {
        self.rrtype = record_type;
        self
    }

    /// Sets the class that is asked for.
    pub fn set_class_code(&mut self, class_code: ClassCode) -> &mut Self {
        self.rrclass = class_code;
        self
    }

    fn decode(reader: &mut Reader<'_>) -> io::Result<Self> {
        Ok(Self {
            name: name::decode(reader)?,
            rrtype: RecordType::from_code(reader.u16()?),
            rrclass: ClassCode::from_code(reader.u16()?),
        })
    }

    fn encode(&self, buf: &mut BytesMut) -> io::Result<()> {
        name::encode(buf, &self.name)?;
        buf.put_u16(self.rrtype.code());
        buf.put_u16(self.rrclass.code());
        Ok(())
    }
}

/// A DNS message, as defined in RFC 1035.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub(crate) xid: u16,
    pub(crate) response: bool,
    pub(crate) opcode: u8,
    pub(crate) authoritative: bool,
    pub(crate) truncated: bool,
    pub(crate) deep_lookup: bool,
    pub(crate) deep_lookup_available: bool,
    pub(crate) authentic_data: bool,
    pub(crate) checking_disabled: bool,
    pub(crate) rcode: ResponseCode,
    pub(crate) questions: Vec<Question>,
    pub(crate) answers: Vec<Record>,
    pub(crate) authority: Vec<Record>,
    pub(crate) additional: Vec<Record>,
}

impl Message {
    /// The 16-bit identifier of the query. The response has the same identifier.
    pub fn xid(&self) -> u16 {
        self.xid
    }

    /// Whether this message is a response (QR).
    pub fn is_response(&self) -> bool {
        self.response
    }

    /// The kind of query in this message (OPCODE).
    pub fn opcode(&self) -> u8 {
        self.opcode
    }

    /// Whether the name server that responded is an authority for the name of the question (AA).
    pub fn is_authoritative(&self) -> bool {
        self.authoritative
    }

    /// Whether this message was truncated (TC).
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Whether recursion is desired (RD).
    pub fn is_deep_lookup(&self) -> bool {
        self.deep_lookup
    }

    /// Whether recursion is available (RA).
    pub fn is_deep_lookup_available(&self) -> bool {
        self.deep_lookup_available
    }

    /// Whether the name server has verified the data of the response (AD), RFC 4035.
    pub fn is_authentic_data(&self) -> bool {
        self.authentic_data
    }

    /// Whether the name server should not verify the data (CD), RFC 4035.
    pub fn is_checking_disabled(&self) -> bool {
        self.checking_disabled
    }

    /// The response code (RCODE), with the upper bits of the OPT record.
    pub fn rcode(&self) -> ResponseCode {
        self.rcode
    }

    /// The question section.
    pub fn questions(&self) -> &[Question] {
        &self.questions
    }

    /// The answer section.
    pub fn answers(&self) -> &[Record] {
        &self.answers
    }

    /// The authority section.
    pub fn authority(&self) -> &[Record] {
        &self.authority
    }

    /// The additional section.
    pub fn additional(&self) -> &[Record] {
        &self.additional
    }

    /// Sets the 16-bit identifier of the query.
    pub fn set_xid(&mut self, xid: u16) -> &mut Self {
        self.xid = xid;
        self
    }

    /// Sets whether this message is a response (QR).
    pub fn set_response(&mut self, response: bool) -> &mut Self {
        self.response = response;
        self
    }

    /// Sets the kind of query in this message (OPCODE).
    pub fn set_opcode(&mut self, opcode: u8) -> &mut Self {
        self.opcode = opcode;
        self
    }

    /// Sets whether the name server that responded is an authority for the name of the question (AA).
    pub fn set_authoritative(&mut self, authoritative: bool) -> &mut Self {
        self.authoritative = authoritative;
        self
    }

    /// Sets whether this message was truncated (TC).
    pub fn set_truncated(&mut self, truncated: bool) -> &mut Self {
        self.truncated = truncated;
        self
    }

    /// Sets whether recursion is desired (RD).
    pub fn set_deep_lookup(&mut self, deep_lookup: bool) -> &mut Self {
        self.deep_lookup = deep_lookup;
        self
    }

    /// Sets whether recursion is available (RA).
    pub fn set_deep_lookup_available(&mut self, deep_lookup_available: bool) -> &mut Self {
        self.deep_lookup_available = deep_lookup_available;
        self
    }

    /// Sets whether the name server has verified the data of the response (AD), RFC 4035.
    pub fn set_authentic_data(&mut self, authentic_data: bool) -> &mut Self {
        self.authentic_data = authentic_data;
        self
    }

    /// Sets whether the name server should not verify the data (CD), RFC 4035.
    pub fn set_checking_disabled(&mut self, checking_disabled: bool) -> &mut Self {
        self.checking_disabled = checking_disabled;
        self
    }

    /// Sets the response code (RCODE).
    pub fn set_rcode(&mut self, rcode: ResponseCode) -> &mut Self {
        self.rcode = rcode;
        self
    }

    /// Sets the question section.
    pub fn set_questions(&mut self, questions: Vec<Question>) -> &mut Self {
        self.questions = questions;
        self
    }

    /// Sets the answer section.
    pub fn set_answers(&mut self, answers: Vec<Record>) -> &mut Self {
        self.answers = answers;
        self
    }

    /// Sets the authority section.
    pub fn set_authority(&mut self, authority: Vec<Record>) -> &mut Self {
        self.authority = authority;
        self
    }

    /// Sets the additional section.
    pub fn set_additional(&mut self, additional: Vec<Record>) -> &mut Self {
        self.additional = additional;
        self
    }

    /// The cookie of the OPT record of this message, RFC 7873.
    pub fn cookie(&self) -> Option<&[u8]> {
        self.cookie_data().map(|data| &data[..])
    }

    pub(crate) fn cookie_data(&self) -> Option<&Bytes> {
        let RData::Opt(extensions) = &self.opt()?.rdata else {
            return None;
        };
        extensions
            .iter()
            .find(|extension| extension.code == Extension::COOKIE)
            .map(|extension| &extension.data)
    }

    /// Decodes a response.
    ///
    /// The counts of the header must match the records of each section, RFC 1035, section 4.1.1. The records that
    /// are missing or not complete are left out of a `datagram`, which is then flagged as
    /// [`truncated`](Self::is_truncated).
    ///
    /// # Errors
    ///
    /// Returns an error if the message is not a response, its header or one of its questions is not complete, or,
    /// unless it is a `datagram`, one of its records is missing.
    pub fn decode(buf: &[u8], datagram: bool) -> io::Result<Self> {
        let mut reader = Reader::new(buf);
        let xid = reader.u16()?;
        let flags = reader.u16()?;
        let has = |flag: u16| flags & flag != 0;
        if !has(flag::RESPONSE) {
            return Err(create_parsing_error(format!(
                "Cannot decode a response from the flags {flags}"
            )));
        }

        let mut counts = [0; 4];
        for count in &mut counts {
            *count = reader.u16()?;
            if *count > MAX_RECORD_COUNT {
                return Err(create_parsing_error(format!(
                    "Section of {count} records exceeds the limit of {MAX_RECORD_COUNT}!"
                )));
            }
        }

        let mut message = Self {
            xid,
            response: true,
            opcode: ((flags >> OPCODE_SHIFT) & 0xf) as u8,
            authoritative: has(flag::AUTHORITATIVE),
            truncated: has(flag::TRUNCATED),
            deep_lookup: has(flag::DEEP_LOOKUP),
            deep_lookup_available: has(flag::DEEP_LOOKUP_AVAILABLE),
            authentic_data: has(flag::AUTHENTIC_DATA),
            checking_disabled: has(flag::CHECKING_DISABLED),
            ..Self::default()
        };

        for _ in 0..counts[0] {
            message.questions.push(Question::decode(&mut reader)?);
        }
        let complete = decode_records(&mut reader, counts[1], &mut message.answers)?
            && decode_records(&mut reader, counts[2], &mut message.authority)?
            && decode_records(&mut reader, counts[3], &mut message.additional)?;
        if !complete && !datagram {
            return Err(create_parsing_error(
                "Message has fewer records than its header counts",
            ));
        }
        message.truncated |= !complete;

        message.rcode = ResponseCode::from_code(
            u16::from(message.extended_rcode()) << EXTENDED_RESPONSE_CODE_SHIFT
                | flags & RESPONSE_CODE_MASK,
        );
        Ok(message)
    }

    /// Encodes this message into the provided buffer. Nothing is written if it fails.
    ///
    /// # Errors
    ///
    /// Returns an error if a name or a record of this message cannot be encoded.
    pub fn encode(&self, buf: &mut BytesMut) -> io::Result<()> {
        let start = buf.len();
        let result = self.encode0(buf);
        if result.is_err() {
            buf.truncate(start);
        }
        result
    }

    pub(crate) fn opt(&self) -> Option<&Record> {
        self.additional
            .iter()
            .find(|record| record.rrtype == RecordType::Opt)
    }

    fn extended_rcode(&self) -> u8 {
        self.opt().map_or(0, Record::extended_rcode)
    }

    fn encode0(&self, buf: &mut BytesMut) -> io::Result<()> {
        let extended_rcode = self.extended_rcode();
        if self.rcode.code() >> EXTENDED_RESPONSE_CODE_SHIFT != u16::from(extended_rcode) {
            return Err(check(format!(
                "The response code {} does not match the extended code {extended_rcode} of the OPT record",
                self.rcode
            )));
        }

        let set = |on: bool, flag: u16| if on { flag } else { 0 };
        let flags = set(self.response, flag::RESPONSE)
            | u16::from(self.opcode & 0xf) << OPCODE_SHIFT
            | set(self.authoritative, flag::AUTHORITATIVE)
            | set(self.truncated, flag::TRUNCATED)
            | set(self.deep_lookup, flag::DEEP_LOOKUP)
            | set(self.deep_lookup_available, flag::DEEP_LOOKUP_AVAILABLE)
            | set(self.authentic_data, flag::AUTHENTIC_DATA)
            | set(self.checking_disabled, flag::CHECKING_DISABLED)
            | self.rcode.code() & RESPONSE_CODE_MASK;

        buf.put_u16(self.xid);
        buf.put_u16(flags);
        for count in [
            self.questions.len(),
            self.answers.len(),
            self.authority.len(),
            self.additional.len(),
        ] {
            buf.put_u16(
                u16::try_from(count).map_err(|_| check("Section may not exceed 65535 records"))?,
            );
        }

        for question in &self.questions {
            question.encode(buf)?;
        }
        for record in self
            .answers
            .iter()
            .chain(&self.authority)
            .chain(&self.additional)
        {
            record.encode(buf)?;
        }
        Ok(())
    }
}

fn decode_records(
    reader: &mut Reader<'_>,
    count: u16,
    records: &mut Vec<Record>,
) -> io::Result<bool> {
    for _ in 0..count {
        match Record::decode(reader)? {
            Some(record) => records.push(record),
            None => return Ok(false),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn record(name: &str, rrtype: RecordType, rdata: RData) -> Record {
        Record {
            name: name.to_owned(),
            rrtype,
            rrclass: ClassCode::In,
            ttl: 300,
            rdata,
        }
    }

    fn encode(message: &Message) -> BytesMut {
        let mut buf = BytesMut::new();
        message.encode(&mut buf).unwrap();
        buf
    }

    fn response() -> Message {
        Message {
            xid: 0xbeef,
            response: true,
            deep_lookup: true,
            deep_lookup_available: true,
            questions: vec![Question {
                name: "example.com.".into(),
                rrtype: RecordType::Any,
                rrclass: ClassCode::In,
            }],
            ..Message::default()
        }
    }

    mod decodeing {
        use super::*;

        #[test]
        fn decodes_compressed_names() {
            let mut bytes = vec![0xbe, 0xef, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
            bytes.extend(b"\x07example\x03com\x00\x00\x01\x00\x01");
            for address in [[1, 1, 1, 1], [2, 2, 2, 2]] {
                bytes.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                bytes.extend(address);
            }

            let message = Message::decode(&bytes, true).unwrap();
            assert!(!message.truncated);
            assert_eq!(message.questions[0].name, "example.com.");
            let addresses: Vec<_> = message.answers.iter().map(Record::address).collect();
            assert_eq!(
                addresses,
                [
                    Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                    Some(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)))
                ]
            );
            assert!(
                message
                    .answers
                    .iter()
                    .all(|record| record.name == "example.com.")
            );
        }

        #[test]
        fn rejects_queries() {
            let mut message = response();
            message.response = false;
            assert!(Message::decode(&encode(&message), false).is_err());
        }

        #[test]
        fn rejects_incomplete_header_and_question() {
            let bytes = encode(&response());
            assert!(Message::decode(&bytes[..11], false).is_err());
            assert!(Message::decode(&bytes[..bytes.len() - 1], false).is_err());
        }

        #[test]
        fn cut_off_datagram() {
            let mut message = response();
            message.answers = vec![
                record(
                    "example.com.",
                    RecordType::A,
                    RData::A(Ipv4Addr::new(1, 1, 1, 1)),
                ),
                record(
                    "example.com.",
                    RecordType::A,
                    RData::A(Ipv4Addr::new(2, 2, 2, 2)),
                ),
            ];
            let bytes = encode(&message);
            let cut = &bytes[..bytes.len() - 2];

            let datagram = Message::decode(cut, true).unwrap();
            assert!(datagram.truncated);
            assert_eq!(datagram.answers.len(), 1);

            assert!(Message::decode(cut, false).is_err());
        }

        #[test]
        fn missing_records() {
            let mut message = response();
            message.answers = vec![record(
                "example.com.",
                RecordType::A,
                RData::A(Ipv4Addr::new(1, 1, 1, 1)),
            )];
            let mut bytes = encode(&message);
            // Claim three answers, while the message ends right after the first one.
            bytes[7] = 3;

            let datagram = Message::decode(&bytes, true).unwrap();
            assert!(datagram.truncated);
            assert_eq!(datagram.answers.len(), 1);
            assert!(Message::decode(&bytes, false).is_err());
        }

        #[test]
        fn ttl_with_top_bit() {
            let mut message = response();
            message.answers = vec![record(
                "example.com.",
                RecordType::A,
                RData::A(Ipv4Addr::new(1, 1, 1, 1)),
            )];
            message.answers[0].ttl = 0x8000_0000;
            let decoded = Message::decode(&encode(&message), false).unwrap();
            assert_eq!(0, decoded.answers[0].ttl);
        }

        #[test]
        fn keeps_malformed_rdata_unknown() {
            let mut message = response();
            message.answers = vec![
                record(
                    "example.com.",
                    RecordType::A,
                    RData::Unknown(Bytes::from_static(&[1, 2, 3])),
                ),
                record(
                    "example.com.",
                    RecordType::Mx,
                    RData::Unknown(Bytes::from_static(&[0, 1])),
                ),
                record(
                    "example.com.",
                    RecordType::Soa,
                    RData::Unknown(Bytes::from_static(&[0, 0, 1, 2, 3])),
                ),
                record(
                    "example.com.",
                    RecordType::Cname,
                    RData::Unknown(Bytes::new()),
                ),
                record(
                    "example.com.",
                    RecordType::Cname,
                    RData::Unknown(Bytes::from_static(&[0, 0xff, 0xff])),
                ),
                record(
                    "example.com.",
                    RecordType::Txt,
                    RData::Unknown(Bytes::new()),
                ),
            ];
            assert_eq!(Message::decode(&encode(&message), false).unwrap(), message);
        }

        #[test]
        fn extended_rcode_from_opt() {
            let mut bytes = encode(&{
                let mut message = response();
                message.rcode = ResponseCode::Badcookie;
                message.additional = vec![Record::opt(512, 1, 0, 0, vec![])];
                message
            });
            assert_eq!(
                Message::decode(&bytes, false).unwrap().rcode,
                ResponseCode::Badcookie
            );

            bytes[3] &= 0xf0;
            assert_eq!(
                Message::decode(&bytes, false).unwrap().rcode,
                ResponseCode::from_code(1 << 4)
            );
        }
    }

    mod encoding {
        use super::*;

        #[test]
        fn round_trips_every_typed_record() {
            let mut message = response();
            message.authentic_data = true;
            message.checking_disabled = true;
            message.authoritative = true;
            message.answers = vec![
                record(
                    "example.com.",
                    RecordType::A,
                    RData::A(Ipv4Addr::new(93, 184, 216, 34)),
                ),
                record(
                    "example.com.",
                    RecordType::Aaaa,
                    RData::Aaaa(Ipv6Addr::LOCALHOST),
                ),
                record(
                    "example.com.",
                    RecordType::Ns,
                    RData::Ns("ns.example.com.".into()),
                ),
                record(
                    "www.example.com.",
                    RecordType::Cname,
                    RData::Cname("example.com.".into()),
                ),
                record(
                    "example.com.",
                    RecordType::Mx,
                    RData::Mx {
                        preference: 10,
                        exchange: "mail.example.com.".into(),
                    },
                ),
                record(
                    "example.com.",
                    RecordType::Txt,
                    RData::Txt(vec![
                        Bytes::from_static(b"v=spf1"),
                        Bytes::from_static(&[0, 255, 1]),
                    ]),
                ),
                record(
                    "example.com.",
                    RecordType::Caa,
                    RData::Caa {
                        flags: 128,
                        tag: "issue".into(),
                        value: Bytes::from_static(b"ca.example"),
                    },
                ),
                record(
                    "_sip._tcp.example.com.",
                    RecordType::Srv,
                    RData::Srv {
                        priority: 1,
                        weight: 2,
                        port: 5060,
                        target: "sip.example.com.".into(),
                    },
                ),
            ];
            message.authority = vec![record(
                "example.com.",
                RecordType::Soa,
                RData::Soa {
                    mname: "ns.example.com.".into(),
                    rname: "root.example.com.".into(),
                    serial: 1,
                    refresh: 2,
                    retry: 3,
                    expire: 4,
                    min: 5,
                },
            )];
            message.additional = vec![
                record(
                    "1.0.0.127.in-addr.arpa.",
                    RecordType::Ptr,
                    RData::Ptr("localhost.".into()),
                ),
                record(
                    "example.com.",
                    RecordType::from_code(65280),
                    RData::Unknown(Bytes::from_static(b"unknown")),
                ),
                record(
                    "old.example.com.",
                    RecordType::Dname,
                    RData::Dname("new.example.com.".into()),
                ),
                Record::opt(
                    1232,
                    1,
                    0,
                    0x8000,
                    vec![Extension::cookie(Bytes::from_static(&[7; 8]))],
                ),
            ];
            message.rcode = ResponseCode::from_code(1 << 4 | 3);

            let decodeed = Message::decode(&encode(&message), false).unwrap();
            assert_eq!(decodeed, message);
            assert_eq!(decodeed.cookie(), Some(&[7u8; 8][..]));
        }

        #[test]
        fn rejects_code_beyond_opt() {
            let mut message = response();
            message.rcode = ResponseCode::Badcookie;

            assert!(message.encode(&mut BytesMut::new()).is_err());
            message.additional = vec![Record::opt(512, 2, 0, 0, vec![])];
            assert!(message.encode(&mut BytesMut::new()).is_err());
            message.additional = vec![Record::opt(512, 1, 0, 0, vec![])];
            assert!(message.encode(&mut BytesMut::new()).is_ok());
        }

        #[test]
        fn subnet_masks_prefix() {
            let extension =
                Extension::subnet(IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255)), 20, 0).unwrap();
            assert_eq!(extension.code, 8);
            assert_eq!(&extension.data[..], &[0, 1, 20, 0, 192, 168, 0xf0]);

            let extension =
                Extension::subnet(IpAddr::V6("2001:db8::1".parse().unwrap()), 32, 0).unwrap();
            assert_eq!(&extension.data[..], &[0, 2, 32, 0, 0x20, 0x01, 0x0d, 0xb8]);

            let extension = Extension::subnet(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 0).unwrap();
            assert_eq!(&extension.data[..], &[0, 1, 0, 0]);

            assert!(Extension::subnet(IpAddr::V4(Ipv4Addr::LOCALHOST), 33, 0).is_err());
        }
    }
}
