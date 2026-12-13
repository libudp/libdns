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

use std::fmt;

/// The type of a [`Record`] or a [`Question`], as defined in RFC 1035.
///
/// [`Record`]: crate::entities::Record
/// [`Question`]: crate::entities::Question
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct RecordType(u16);

impl RecordType {
    /// The [`RecordType`] for the provided code.
    pub const fn from_code(code: u16) -> Self {
        Self(code)
    }

    /// The integer code of this type.
    pub const fn code(self) -> u16 {
        self.0
    }

    /// Address record, RFC 1035. Returns a 32-bit IPv4 address.
    pub const A: Self = Self(1);
    /// Name server record, RFC 1035. Delegates a zone to use the given authoritative name servers.
    pub const NS: Self = Self(2);
    /// Canonical name record, RFC 1035. Alias of one name to another, the lookup will continue with the new name.
    pub const CNAME: Self = Self(5);
    /// Start of authority record, RFC 1035 and RFC 2308.
    pub const SOA: Self = Self(6);
    /// Pointer record, RFC 1035. Unlike a CNAME, the name is returned without further lookup.
    pub const PTR: Self = Self(12);
    /// Mail exchange record, RFC 1035.
    pub const MX: Self = Self(15);
    /// Text record, RFC 1035.
    pub const TXT: Self = Self(16);
    /// Responsible person record, RFC 1183.
    pub const RP: Self = Self(17);
    /// AFS database record, RFC 1183.
    pub const AFSDB: Self = Self(18);
    /// Signature record, RFC 2535.
    pub const SIG: Self = Self(24);
    /// Key record, RFC 2535 and RFC 2930.
    pub const KEY: Self = Self(25);
    /// IPv6 address record, RFC 3596. Returns a 128-bit IPv6 address.
    pub const AAAA: Self = Self(28);
    /// Location record, RFC 1876.
    pub const LOC: Self = Self(29);
    /// Service locator, RFC 2782.
    pub const SRV: Self = Self(33);
    /// Naming authority pointer record, RFC 3403.
    pub const NAPTR: Self = Self(35);
    /// Key exchanger record, RFC 2230.
    pub const KX: Self = Self(36);
    /// Certificate record, RFC 4398.
    pub const CERT: Self = Self(37);
    /// Delegation name record, RFC 2672. Alias of a name and all its subnames.
    pub const DNAME: Self = Self(39);
    /// Option record, RFC 2671. This is a pseudo record type needed to support EDNS.
    pub const OPT: Self = Self(41);
    /// Address prefix list record, RFC 3123.
    pub const APL: Self = Self(42);
    /// Delegation signer record, RFC 4034.
    pub const DS: Self = Self(43);
    /// SSH public key fingerprint record, RFC 4255.
    pub const SSHFP: Self = Self(44);
    /// IPsec key record, RFC 4025.
    pub const IPSECKEY: Self = Self(45);
    /// DNSSEC signature record, RFC 4034.
    pub const RRSIG: Self = Self(46);
    /// Next-secure record, RFC 4034. Used to prove a name does not exist.
    pub const NSEC: Self = Self(47);
    /// DNS key record, RFC 4034.
    pub const DNSKEY: Self = Self(48);
    /// DHCP identifier record, RFC 4701.
    pub const DHCID: Self = Self(49);
    /// NSEC record version 3, RFC 5155.
    pub const NSEC3: Self = Self(50);
    /// NSEC3 parameters record, RFC 5155.
    pub const NSEC3PARAM: Self = Self(51);
    /// TLSA certificate association record, RFC 6698.
    pub const TLSA: Self = Self(52);
    /// S/MIME certificate association record, RFC 8162.
    pub const SMIMEA: Self = Self(53);
    /// Host identity protocol record, RFC 5205.
    pub const HIP: Self = Self(55);
    /// Child DS record, RFC 7344.
    pub const CDS: Self = Self(59);
    /// Child DNSKEY record, RFC 7344.
    pub const CDNSKEY: Self = Self(60);
    /// OpenPGP public key record, RFC 7929.
    pub const OPENPGPKEY: Self = Self(61);
    /// Child-to-parent synchronization record, RFC 7477.
    pub const CSYNC: Self = Self(62);
    /// Message digest for DNS zones, RFC 8976.
    pub const ZONEMD: Self = Self(63);
    /// Service binding record, RFC 9460.
    pub const SVCB: Self = Self(64);
    /// Service binding record for HTTPS, RFC 9460.
    pub const HTTPS: Self = Self(65);
    /// Sender policy framework record, RFC 4408.
    pub const SPF: Self = Self(99);
    /// Secret key record, RFC 2930.
    pub const TKEY: Self = Self(249);
    /// Transaction signature record, RFC 2845.
    pub const TSIG: Self = Self(250);
    /// Incremental zone transfer record, RFC 1996.
    pub const IXFR: Self = Self(251);
    /// Authoritative zone transfer record, RFC 1035.
    pub const AXFR: Self = Self(252);
    /// All cached records, RFC 1035.
    pub const ANY: Self = Self(255);
    /// Certification authority authorization record, RFC 6844.
    pub const CAA: Self = Self(257);
    /// DNSSEC trust authorities record.
    pub const TA: Self = Self(32768);
    /// DNSSEC lookaside validation record, RFC 4431.
    pub const DLV: Self = Self(32769);

    /// The name of this type, or `None` if this code has no name here.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::A => Some("A"),
            Self::NS => Some("NS"),
            Self::CNAME => Some("CNAME"),
            Self::SOA => Some("SOA"),
            Self::PTR => Some("PTR"),
            Self::MX => Some("MX"),
            Self::TXT => Some("TXT"),
            Self::RP => Some("RP"),
            Self::AFSDB => Some("AFSDB"),
            Self::SIG => Some("SIG"),
            Self::KEY => Some("KEY"),
            Self::AAAA => Some("AAAA"),
            Self::LOC => Some("LOC"),
            Self::SRV => Some("SRV"),
            Self::NAPTR => Some("NAPTR"),
            Self::KX => Some("KX"),
            Self::CERT => Some("CERT"),
            Self::DNAME => Some("DNAME"),
            Self::OPT => Some("OPT"),
            Self::APL => Some("APL"),
            Self::DS => Some("DS"),
            Self::SSHFP => Some("SSHFP"),
            Self::IPSECKEY => Some("IPSECKEY"),
            Self::RRSIG => Some("RRSIG"),
            Self::NSEC => Some("NSEC"),
            Self::DNSKEY => Some("DNSKEY"),
            Self::DHCID => Some("DHCID"),
            Self::NSEC3 => Some("NSEC3"),
            Self::NSEC3PARAM => Some("NSEC3PARAM"),
            Self::TLSA => Some("TLSA"),
            Self::SMIMEA => Some("SMIMEA"),
            Self::HIP => Some("HIP"),
            Self::CDS => Some("CDS"),
            Self::CDNSKEY => Some("CDNSKEY"),
            Self::OPENPGPKEY => Some("OPENPGPKEY"),
            Self::CSYNC => Some("CSYNC"),
            Self::ZONEMD => Some("ZONEMD"),
            Self::SVCB => Some("SVCB"),
            Self::HTTPS => Some("HTTPS"),
            Self::SPF => Some("SPF"),
            Self::TKEY => Some("TKEY"),
            Self::TSIG => Some("TSIG"),
            Self::IXFR => Some("IXFR"),
            Self::AXFR => Some("AXFR"),
            Self::ANY => Some("ANY"),
            Self::CAA => Some("CAA"),
            Self::TA => Some("TA"),
            Self::DLV => Some("DLV"),
            _ => None,
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "TYPE{}", self.0),
        }
    }
}

impl fmt::Debug for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
