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

use crate::entities::message::Message;
use crate::utils::buffer::{check, create_parsing_error};
use bytes::{Buf, BufMut, BytesMut};
use std::io;

const MAX_MESSAGE_SIZE: usize = 0xFFFF;

pub(crate) struct PacketBufferHandler {
    buffer: BytesMut,
    max_buffer_size: usize,
    remaining: usize,
}

impl Default for PacketBufferHandler {
    fn default() -> Self {
        Self::new(MAX_MESSAGE_SIZE)
    }
}

impl PacketBufferHandler {
    pub(crate) fn new(max_buffer_size: usize) -> Self {
        Self {
            buffer: BytesMut::new(),
            max_buffer_size,
            remaining: 0,
        }
    }

    pub(crate) fn read(&mut self, data: &[u8]) -> Vec<io::Result<Message>> {
        self.buffer.extend_from_slice(data);
        let mut messages = Vec::new();
        loop {
            self.skip_remaining();
            if self.buffer.len() < 2 {
                return messages;
            }
            let length = usize::from(u16::from_be_bytes([self.buffer[0], self.buffer[1]]));
            if length > self.max_buffer_size {
                messages.push(Err(self.skip_oversized(length)));
            } else if self.buffer.len() >= 2 + length {
                self.buffer.advance(2);
                let content = self.buffer.split_to(length);
                messages.push(Message::decode(&content, false));
            } else {
                return messages;
            }
        }
    }

    fn skip_remaining(&mut self) {
        let skipped = self.remaining.min(self.buffer.len());
        self.buffer.advance(skipped);
        self.remaining -= skipped;
    }

    fn skip_oversized(&mut self, length: usize) -> io::Error {
        let size = 2 + length;
        let skipped = size.min(self.buffer.len());
        self.buffer.advance(skipped);
        self.remaining = size - skipped;
        create_parsing_error(format!(
            "Message of {length} bytes exceeds the limit of {} bytes!",
            self.max_buffer_size
        ))
    }

    pub(crate) fn write(message: &Message, out: &mut BytesMut) -> io::Result<()> {
        let start = out.len();
        out.put_u16(0);
        let encoded = message.encode(out).and_then(|()| {
            let length = out.len() - start - 2;
            if length > MAX_MESSAGE_SIZE {
                return Err(check(format!(
                    "Message of {length} bytes does not fit in {MAX_MESSAGE_SIZE} bytes!"
                )));
            }
            out[start..start + 2].copy_from_slice(&(length as u16).to_be_bytes());
            Ok(())
        });
        if encoded.is_err() {
            out.truncate(start);
        }
        encoded
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::class_code::ClassCode;
    use crate::entities::message::Question;
    use crate::entities::record::{RData, Record};
    use crate::entities::record_type::RecordType;

    fn message(xid: u16) -> Message {
        Message {
            xid,
            response: true,
            questions: vec![Question {
                name: "example.com.".to_owned(),
                rrtype: RecordType::A,
                rrclass: ClassCode::IN,
            }],
            ..Message::default()
        }
    }

    fn frame(message: &Message) -> Vec<u8> {
        let mut out = BytesMut::new();
        PacketBufferHandler::write(message, &mut out).unwrap();
        out.to_vec()
    }

    fn ids(results: Vec<io::Result<Message>>) -> Vec<u16> {
        results
            .into_iter()
            .map(|result| result.unwrap().xid)
            .collect()
    }

    mod writing {
        use super::*;

        #[test]
        fn length_prefix() {
            let bytes = frame(&message(7));
            let mut encoded = BytesMut::new();
            message(7).encode(&mut encoded).unwrap();

            assert_eq!(
                encoded.len(),
                usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
            );
            assert_eq!(&encoded[..], &bytes[2..]);
        }

        #[test]
        fn failure_keeps_buffer() {
            let mut unencodable = message(1);
            unencodable.questions[0].name = format!("{}.", "a".repeat(64));

            let mut too_big = message(1);
            too_big.answers = vec![Record {
                name: "example.com.".to_owned(),
                rrtype: RecordType::TXT,
                rrclass: ClassCode::IN,
                ttl: 0,
                rdata: RData::Txt(vec![bytes::Bytes::from(vec![0; 255]); 260]),
            }];

            for bad in [unencodable, too_big] {
                let mut out = BytesMut::from(&b"xy"[..]);
                let error = PacketBufferHandler::write(&bad, &mut out).unwrap_err();
                assert_eq!(io::ErrorKind::InvalidInput, error.kind());
                assert_eq!(b"xy", &out[..]);
            }
        }
    }

    mod reading {
        use super::*;

        #[test]
        fn partial_input() {
            let mut handler = PacketBufferHandler::default();
            let (first, second) = (frame(&message(1)), frame(&message(2)));
            let split = first.len() + 5;
            let bytes = [first, second].concat();

            // The start of the next message is kept until the rest comes in.
            assert_eq!(vec![1], ids(handler.read(&bytes[..split])));
            assert_eq!(vec![2], ids(handler.read(&bytes[split..])));

            let single = frame(&message(3));
            assert!(handler.read(&single[..single.len() - 1]).is_empty());
            assert_eq!(vec![3], ids(handler.read(&single[single.len() - 1..])));

            let together = [frame(&message(4)), frame(&message(5)), frame(&message(6))].concat();
            assert_eq!(vec![4, 5, 6], ids(handler.read(&together)));
        }

        #[test]
        fn bad_input() {
            let mut handler = PacketBufferHandler::default();
            let bytes = [vec![0, 3, 1, 2, 3], frame(&message(2))].concat();
            let mut results = handler.read(&bytes);
            assert_eq!(2, results.len());
            assert!(results.remove(0).is_err());
            assert_eq!(2, results.remove(0).unwrap().xid);

            let mut limited = PacketBufferHandler::new(20);
            let big = frame(&message(1));
            let small = frame(&Message {
                xid: 2,
                response: true,
                ..Message::default()
            });
            assert!(big.len() > 22 && small.len() <= 22);
            let mut results = limited.read(&[big, small].concat());
            assert_eq!(2, results.len());
            assert_eq!(
                io::ErrorKind::InvalidData,
                results.remove(0).unwrap_err().kind()
            );
            assert_eq!(2, results.remove(0).unwrap().xid);
        }
    }
}
