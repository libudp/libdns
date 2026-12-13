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

use crate::entities::{ClassCode, RecordType};
use crate::utils::buffer::{Reader, check, create_parsing_error};
use crate::utils::name::{self, ROOT};
use bytes::{BufMut, Bytes, BytesMut};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_TTL: u32 = i32::MAX as u32;

/// A resource record of a [`Message`], as defined in RFC 1035.
///
/// [`Message`]: crate::entities::Message
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub(crate) name: String,
    pub(crate) rrtype: RecordType,
    pub(crate) rrclass: ClassCode,
    pub(crate) ttl: u32,
    pub(crate) rdata: RData,
}

/// The data of a [`Record`].
///
/// The data of a type that is not listed here is kept as [`Unknown`](Self::Unknown).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    /// The raw data of any other type.
    Unknown(Bytes),
    /// The IPv4 address of an A record.
    A(Ipv4Addr),
    /// The IPv6 address of an AAAA record.
    Aaaa(Ipv6Addr),
    /// The name of an authoritative name server.
    Ns(String),
    /// The canonical name of an alias.
    Cname(String),
    /// The name that replaces the name of a DNAME record.
    Dname(String),
    /// The name of a PTR record.
    Ptr(String),
    /// The data of an MX record.
    Mx {
        /// The preference of this record among the others, lower values are preferred.
        preference: u16,
        /// The name of the host that acts as a mail exchange.
        exchange: String,
    },
    /// The data of an SRV record, RFC 2782.
    Srv {
        /// The priority of the target, lower values are used first.
        priority: u16,
        /// The weight of the target among the targets with the same priority.
        weight: u16,
        /// The port of the service.
        port: u16,
        /// The name of the host of the service.
        target: String,
    },
    /// The strings of a TXT record.
    Txt(Vec<Bytes>),
    /// The data of a CAA record, RFC 6844.
    Caa {
        /// The flags of the property.
        flags: u8,
        /// The name of the property.
        tag: String,
        /// The value of the property.
        value: Bytes,
    },
    /// The data of an SOA record.
    Soa {
        /// The name of the primary name server of the zone.
        mname: String,
        /// The mailbox of the person responsible for the zone.
        rname: String,
        /// The version number of the zone.
        serial: u32,
        /// The time, in seconds, before the zone should be refreshed.
        refresh: u32,
        /// The time, in seconds, before a failed refresh should be retried.
        retry: u32,
        /// The time, in seconds, after which the zone is no longer authoritative.
        expire: u32,
        /// The minimum TTL, in seconds, which is also used for negative responses.
        min: u32,
    },
    /// The options of an OPT record.
    Opt(Vec<Extension>),
}

/// An option of the OPT record, as defined in RFC 6891.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    pub(crate) code: u16,
    pub(crate) data: Bytes,
}

/// An OPT record keeps the extended response code, the version and the flags in its TTL, RFC 6891, section 6.1.3.
const OPT_EXTENDED_RCODE_SHIFT: u32 = 24;
const OPT_VERSION_SHIFT: u32 = 16;

impl Extension {
    /// The code of the client subnet option, RFC 7871.
    pub const CLIENT_SUBNET: u16 = 8;
    /// The code of the cookie option, RFC 7873.
    pub const COOKIE: u16 = 10;

    /// Creates an option with the provided code and data.
    pub fn new(code: u16, data: impl Into<Bytes>) -> Self {
        Self {
            code,
            data: data.into(),
        }
    }

    /// The code of this option.
    pub fn code(&self) -> u16 {
        self.code
    }

    /// The data of this option.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Sets the code of this option.
    pub fn set_code(&mut self, code: u16) -> &mut Self {
        self.code = code;
        self
    }

    /// Sets the data of this option.
    pub fn set_data(&mut self, data: impl Into<Bytes>) -> &mut Self {
        self.data = data.into();
        self
    }

    /// Creates the cookie option with the provided cookie.
    pub fn cookie(cookie: impl Into<Bytes>) -> Self {
        Self {
            code: Self::COOKIE,
            data: cookie.into(),
        }
    }

    /// Creates the client subnet option for the provided address.
    ///
    /// The bits of the address behind the source prefix length are set to zero.
    ///
    /// # Errors
    ///
    /// Returns an error if the source prefix length is longer than the address.
    pub fn subnet(
        address: IpAddr,
        source_prefix_length: u8,
        scope_prefix_length: u8,
    ) -> io::Result<Self> {
        let (family, octets) = match address {
            IpAddr::V4(address) => (1u16, address.octets().to_vec()),
            IpAddr::V6(address) => (2u16, address.octets().to_vec()),
        };
        if usize::from(source_prefix_length) > octets.len() * 8 {
            return Err(check(format!(
                "Provided prefix length {source_prefix_length} exceeds the {} bits of the address",
                octets.len() * 8
            )));
        }

        let used = usize::from(source_prefix_length).div_ceil(8);
        let mut data = BytesMut::with_capacity(4 + used);
        data.put_u16(family);
        data.put_u8(source_prefix_length);
        data.put_u8(scope_prefix_length);
        data.put_slice(&octets[..used]);
        if source_prefix_length % 8 != 0 {
            let last = data.len() - 1;
            data[last] &= (0xFFu16 << (8 - source_prefix_length % 8)) as u8;
        }
        Ok(Self {
            code: Self::CLIENT_SUBNET,
            data: data.freeze(),
        })
    }
}

impl Record {
    /// The DNSSEC OK flag of an OPT record, RFC 3225.
    pub const DNSSEC_OK: u16 = 0x8000;

    /// Creates a record with the provided name, type, class, time to live and data.
    pub fn new(
        name: impl Into<String>,
        record_type: RecordType,
        class_code: ClassCode,
        ttl: u32,
        data: RData,
    ) -> Self {
        Self {
            name: name.into(),
            rrtype: record_type,
            rrclass: class_code,
            ttl,
            rdata: data,
        }
    }

    /// The name this record belongs to.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The type of this record.
    pub fn record_type(&self) -> RecordType {
        self.rrtype
    }

    /// The class of this record.
    pub fn class_code(&self) -> ClassCode {
        self.rrclass
    }

    /// The time, in seconds, this record may be cached.
    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    /// The data of this record.
    pub fn data(&self) -> &RData {
        &self.rdata
    }

    /// Sets the name this record belongs to.
    pub fn set_name(&mut self, name: impl Into<String>) -> &mut Self {
        self.name = name.into();
        self
    }

    /// Sets the type of this record.
    pub fn set_record_type(&mut self, record_type: RecordType) -> &mut Self {
        self.rrtype = record_type;
        self
    }

    /// Sets the class of this record.
    pub fn set_class_code(&mut self, class_code: ClassCode) -> &mut Self {
        self.rrclass = class_code;
        self
    }

    /// Sets the time, in seconds, this record may be cached.
    pub fn set_ttl(&mut self, ttl: u32) -> &mut Self {
        self.ttl = ttl;
        self
    }

    /// Sets the data of this record.
    pub fn set_data(&mut self, data: RData) -> &mut Self {
        self.rdata = data;
        self
    }

    /// Creates an A or AAAA record for the provided address.
    pub fn from_address(name: &str, address: IpAddr) -> Self {
        let (rrtype, rdata) = match address {
            IpAddr::V4(address) => (RecordType::A, RData::A(address)),
            IpAddr::V6(address) => (RecordType::Aaaa, RData::Aaaa(address)),
        };
        Self {
            name: name::qualified(name),
            rrtype,
            rrclass: ClassCode::In,
            ttl: 0,
            rdata,
        }
    }

    /// Creates an OPT record, RFC 6891.
    pub fn opt(
        max_payload_size: u16,
        extended_rcode: u8,
        version: u8,
        flags: u16,
        extensions: Vec<Extension>,
    ) -> Self {
        Self {
            name: ROOT.to_owned(),
            rrtype: RecordType::Opt,
            rrclass: ClassCode::from_code(max_payload_size),
            ttl: u32::from(extended_rcode) << OPT_EXTENDED_RCODE_SHIFT
                | u32::from(version) << OPT_VERSION_SHIFT
                | u32::from(flags),
            rdata: RData::Opt(extensions),
        }
    }

    /// The upper 8 bits of the response code, if this is an OPT record.
    pub fn extended_rcode(&self) -> u8 {
        (self.ttl >> OPT_EXTENDED_RCODE_SHIFT) as u8
    }

    /// The EDNS version, if this is an OPT record.
    pub fn version(&self) -> u8 {
        (self.ttl >> OPT_VERSION_SHIFT) as u8
    }

    /// The raw EDNS flags, if this is an OPT record, see [`DNSSEC_OK`](Self::DNSSEC_OK).
    pub fn flags_raw(&self) -> u16 {
        self.ttl as u16
    }

    /// The address of an A or AAAA record, `None` for any other type.
    pub fn address(&self) -> Option<IpAddr> {
        match &self.rdata {
            RData::A(address) => Some(IpAddr::V4(*address)),
            RData::Aaaa(address) => Some(IpAddr::V6(*address)),
            _ => None,
        }
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> io::Result<Option<Self>> {
        let start = reader.pos;
        if reader.remaining() == 0 {
            return Ok(None);
        }
        let name = name::decode(reader)?;
        if reader.remaining() < 10 {
            reader.pos = start;
            return Ok(None);
        }

        let rrtype = RecordType::from_code(reader.u16()?);
        let rrclass = ClassCode::from_code(reader.u16()?);
        // A TTL with the most significant bit set is treated as zero, RFC 2181, section 8.
        let ttl = match reader.u32()? {
            ttl if ttl > MAX_TTL => 0,
            ttl => ttl,
        };
        let length = usize::from(reader.u16()?);
        if reader.remaining() < length {
            reader.pos = start;
            return Ok(None);
        }

        let end = reader.pos + length;
        let rdata = decode0(reader.buf, reader.pos, end, rrtype)?;
        reader.pos = end;
        Ok(Some(Self {
            name,
            rrtype,
            rrclass,
            ttl,
            rdata,
        }))
    }

    pub(crate) fn encode(&self, buf: &mut BytesMut) -> io::Result<()> {
        let start = buf.len();
        let result = self.encode0(buf);
        if result.is_err() {
            buf.truncate(start);
        }
        result
    }

    fn encode0(&self, buf: &mut BytesMut) -> io::Result<()> {
        name::encode(buf, &self.name)?;
        buf.put_u16(self.rrtype.code());
        buf.put_u16(self.rrclass.code());
        buf.put_u32(self.ttl);

        let at = buf.len();
        buf.put_u16(0);
        self.rdata.encode_data(buf)?;
        let length = u16::try_from(buf.len() - at - 2)
            .map_err(|_| check("RDATA may not exceed 65535 bytes"))?;
        buf[at..at + 2].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }
}

fn decode0(buf: &[u8], start: usize, end: usize, rrtype: RecordType) -> io::Result<RData> {
    let mut reader = Reader {
        buf: &buf[..end],
        pos: start,
    };
    match decode_data(&mut reader, rrtype) {
        Ok(rdata) if reader.remaining() == 0 => Ok(rdata),
        _ => Ok(RData::Unknown(Bytes::copy_from_slice(&buf[start..end]))),
    }
}

fn decode_data(reader: &mut Reader<'_>, rrtype: RecordType) -> io::Result<RData> {
    match rrtype {
        // The RDATA of these types is exactly one name, RFC 1035, section 3.3.
        RecordType::Ns => name::decode(reader).map(RData::Ns),
        RecordType::Cname => name::decode(reader).map(RData::Cname),
        RecordType::Dname => name::decode(reader).map(RData::Dname),
        RecordType::Ptr => name::decode(reader).map(RData::Ptr),
        RecordType::A => Ok(RData::A(Ipv4Addr::from(
            <[u8; 4]>::try_from(reader.take(4)?).unwrap(),
        ))),
        RecordType::Aaaa => Ok(RData::Aaaa(Ipv6Addr::from(
            <[u8; 16]>::try_from(reader.take(16)?).unwrap(),
        ))),
        RecordType::Mx if reader.remaining() >= 3 => Ok(RData::Mx {
            preference: reader.u16()?,
            exchange: name::decode(reader)?,
        }),
        RecordType::Srv if reader.remaining() >= 7 => Ok(RData::Srv {
            priority: reader.u16()?,
            weight: reader.u16()?,
            port: reader.u16()?,
            target: name::decode(reader)?,
        }),
        // At least one character-string, RFC 1035, section 3.3.14.
        RecordType::Txt if reader.remaining() > 0 => {
            let mut values = Vec::new();
            while reader.remaining() > 0 {
                let length = usize::from(reader.u8()?);
                values.push(Bytes::copy_from_slice(reader.take(length)?));
            }
            Ok(RData::Txt(values))
        }
        RecordType::Caa => {
            let flags = reader.u8()?;
            let length = usize::from(reader.u8()?);
            let tag = reader
                .take(length)?
                .iter()
                .map(|&byte| char::from(byte))
                .collect();
            let value = Bytes::copy_from_slice(reader.take(reader.remaining())?);
            Ok(RData::Caa { flags, tag, value })
        }
        RecordType::Soa => {
            let mname = name::decode(reader)?;
            let rname = name::decode(reader)?;
            if reader.remaining() != 20 {
                return Err(create_parsing_error(
                    "SOA record has to end with 5 integers",
                ));
            }
            Ok(RData::Soa {
                mname,
                rname,
                serial: reader.u32()?,
                refresh: reader.u32()?,
                retry: reader.u32()?,
                expire: reader.u32()?,
                min: reader.u32()?,
            })
        }
        RecordType::Opt => {
            let mut extensions = Vec::new();
            while reader.remaining() > 0 {
                let code = reader.u16()?;
                let length = usize::from(reader.u16()?);
                extensions.push(Extension {
                    code,
                    data: Bytes::copy_from_slice(reader.take(length)?),
                });
            }
            Ok(RData::Opt(extensions))
        }
        _ => Err(create_parsing_error("Record has no typed RDATA")),
    }
}

impl RData {
    fn encode_data(&self, buf: &mut BytesMut) -> io::Result<()> {
        match self {
            Self::Unknown(bytes) => buf.put_slice(bytes),
            Self::A(address) => buf.put_slice(&address.octets()),
            Self::Aaaa(address) => buf.put_slice(&address.octets()),
            Self::Ns(name) | Self::Cname(name) | Self::Dname(name) | Self::Ptr(name) => {
                name::encode(buf, name)?
            }
            Self::Mx {
                preference,
                exchange,
            } => {
                buf.put_u16(*preference);
                name::encode(buf, exchange)?;
            }
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                buf.put_u16(*priority);
                buf.put_u16(*weight);
                buf.put_u16(*port);
                name::encode(buf, target)?;
            }
            Self::Txt(values) => {
                for value in values {
                    buf.put_u8(
                        u8::try_from(value.len())
                            .map_err(|_| check("TXT string may not exceed 255 bytes"))?,
                    );
                    buf.put_slice(value);
                }
            }
            Self::Caa { flags, tag, value } => {
                let tag = tag
                    .chars()
                    .map(|char| u8::try_from(u32::from(char)))
                    .collect::<Result<Vec<_>, _>>()
                    .ok()
                    .filter(|tag| tag.len() <= 255)
                    .ok_or_else(|| {
                        check("CAA tag may not be longer than 255 ISO-8859-1 characters")
                    })?;
                buf.put_u8(*flags);
                buf.put_u8(tag.len() as u8);
                buf.put_slice(&tag);
                buf.put_slice(value);
            }
            Self::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                min,
            } => {
                name::encode(buf, mname)?;
                name::encode(buf, rname)?;
                for value in [serial, refresh, retry, expire, min] {
                    buf.put_u32(*value);
                }
            }
            Self::Opt(extensions) => {
                for extension in extensions {
                    let length = u16::try_from(extension.data.len())
                        .map_err(|_| check("Extension may not exceed 65535 bytes"))?;
                    buf.put_u16(extension.code);
                    buf.put_u16(length);
                    buf.put_slice(&extension.data);
                }
            }
        }
        Ok(())
    }
}
