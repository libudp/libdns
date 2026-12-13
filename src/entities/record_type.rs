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
#[repr(u16)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RecordType {
    /// Address record, RFC 1035. Returns a 32-bit IPv4 address.
    A = 1,
    /// Name server record, RFC 1035. Delegates a zone to use the given authoritative name servers.
    Ns = 2,
    /// Canonical name record, RFC 1035. Alias of one name to another, the lookup will continue with the new name.
    Cname = 5,
    /// Start of authority record, RFC 1035 and RFC 2308.
    Soa = 6,
    /// Pointer record, RFC 1035. Unlike a CNAME, the name is returned without further lookup.
    Ptr = 12,
    /// Mail exchange record, RFC 1035.
    Mx = 15,
    /// Text record, RFC 1035.
    Txt = 16,
    /// Responsible person record, RFC 1183.
    Rp = 17,
    /// AFS database record, RFC 1183.
    Afsdb = 18,
    /// Signature record, RFC 2535.
    Sig = 24,
    /// Key record, RFC 2535 and RFC 2930.
    Key = 25,
    /// IPv6 address record, RFC 3596. Returns a 128-bit IPv6 address.
    Aaaa = 28,
    /// Location record, RFC 1876.
    Loc = 29,
    /// Service locator, RFC 2782.
    Srv = 33,
    /// Naming authority pointer record, RFC 3403.
    Naptr = 35,
    /// Key exchanger record, RFC 2230.
    Kx = 36,
    /// Certificate record, RFC 4398.
    Cert = 37,
    /// Delegation name record, RFC 2672. Alias of a name and all its subnames.
    Dname = 39,
    /// Option record, RFC 2671. This is a pseudo record type needed to support EDNS.
    Opt = 41,
    /// Address prefix list record, RFC 3123.
    Apl = 42,
    /// Delegation signer record, RFC 4034.
    Ds = 43,
    /// SSH public key fingerprint record, RFC 4255.
    Sshfp = 44,
    /// IPsec key record, RFC 4025.
    Ipseckey = 45,
    /// DNSSEC signature record, RFC 4034.
    Rrsig = 46,
    /// Next-secure record, RFC 4034. Used to prove a name does not exist.
    Nsec = 47,
    /// DNS key record, RFC 4034.
    Dnskey = 48,
    /// DHCP identifier record, RFC 4701.
    Dhcid = 49,
    /// NSEC record version 3, RFC 5155.
    Nsec3 = 50,
    /// NSEC3 parameters record, RFC 5155.
    Nsec3param = 51,
    /// TLSA certificate association record, RFC 6698.
    Tlsa = 52,
    /// S/MIME certificate association record, RFC 8162.
    Smimea = 53,
    /// Host identity protocol record, RFC 5205.
    Hip = 55,
    /// Child DS record, RFC 7344.
    Cds = 59,
    /// Child DNSKEY record, RFC 7344.
    Cdnskey = 60,
    /// OpenPGP public key record, RFC 7929.
    Openpgpkey = 61,
    /// Child-to-parent synchronization record, RFC 7477.
    Csync = 62,
    /// Message digest for DNS zones, RFC 8976.
    Zonemd = 63,
    /// Service binding record, RFC 9460.
    Svcb = 64,
    /// Service binding record for HTTPS, RFC 9460.
    Https = 65,
    /// Sender policy framework record, RFC 4408.
    Spf = 99,
    /// Secret key record, RFC 2930.
    Tkey = 249,
    /// Transaction signature record, RFC 2845.
    Tsig = 250,
    /// Incremental zone transfer record, RFC 1996.
    Ixfr = 251,
    /// Authoritative zone transfer record, RFC 1035.
    Axfr = 252,
    /// All cached records, RFC 1035.
    Any = 255,
    /// Certification authority authorization record, RFC 6844.
    Caa = 257,
    /// DNSSEC trust authorities record.
    Ta = 32768,
    /// DNSSEC lookaside validation record, RFC 4431.
    Dlv = 32769,
    /// A type that has no variant here.
    Unknown(u16),
}

impl RecordType {
    /// The [`RecordType`] for the provided code.
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            17 => Self::Rp,
            18 => Self::Afsdb,
            24 => Self::Sig,
            25 => Self::Key,
            28 => Self::Aaaa,
            29 => Self::Loc,
            33 => Self::Srv,
            35 => Self::Naptr,
            36 => Self::Kx,
            37 => Self::Cert,
            39 => Self::Dname,
            41 => Self::Opt,
            42 => Self::Apl,
            43 => Self::Ds,
            44 => Self::Sshfp,
            45 => Self::Ipseckey,
            46 => Self::Rrsig,
            47 => Self::Nsec,
            48 => Self::Dnskey,
            49 => Self::Dhcid,
            50 => Self::Nsec3,
            51 => Self::Nsec3param,
            52 => Self::Tlsa,
            53 => Self::Smimea,
            55 => Self::Hip,
            59 => Self::Cds,
            60 => Self::Cdnskey,
            61 => Self::Openpgpkey,
            62 => Self::Csync,
            63 => Self::Zonemd,
            64 => Self::Svcb,
            65 => Self::Https,
            99 => Self::Spf,
            249 => Self::Tkey,
            250 => Self::Tsig,
            251 => Self::Ixfr,
            252 => Self::Axfr,
            255 => Self::Any,
            257 => Self::Caa,
            32768 => Self::Ta,
            32769 => Self::Dlv,
            _ => Self::Unknown(code),
        }
    }

    /// The integer code of this type.
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Rp => 17,
            Self::Afsdb => 18,
            Self::Sig => 24,
            Self::Key => 25,
            Self::Aaaa => 28,
            Self::Loc => 29,
            Self::Srv => 33,
            Self::Naptr => 35,
            Self::Kx => 36,
            Self::Cert => 37,
            Self::Dname => 39,
            Self::Opt => 41,
            Self::Apl => 42,
            Self::Ds => 43,
            Self::Sshfp => 44,
            Self::Ipseckey => 45,
            Self::Rrsig => 46,
            Self::Nsec => 47,
            Self::Dnskey => 48,
            Self::Dhcid => 49,
            Self::Nsec3 => 50,
            Self::Nsec3param => 51,
            Self::Tlsa => 52,
            Self::Smimea => 53,
            Self::Hip => 55,
            Self::Cds => 59,
            Self::Cdnskey => 60,
            Self::Openpgpkey => 61,
            Self::Csync => 62,
            Self::Zonemd => 63,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Spf => 99,
            Self::Tkey => 249,
            Self::Tsig => 250,
            Self::Ixfr => 251,
            Self::Axfr => 252,
            Self::Any => 255,
            Self::Caa => 257,
            Self::Ta => 32768,
            Self::Dlv => 32769,
            Self::Unknown(code) => code,
        }
    }

    /// The name of this type, or `None` if this code has no name here.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::A => Some("A"),
            Self::Ns => Some("NS"),
            Self::Cname => Some("CNAME"),
            Self::Soa => Some("SOA"),
            Self::Ptr => Some("PTR"),
            Self::Mx => Some("MX"),
            Self::Txt => Some("TXT"),
            Self::Rp => Some("RP"),
            Self::Afsdb => Some("AFSDB"),
            Self::Sig => Some("SIG"),
            Self::Key => Some("KEY"),
            Self::Aaaa => Some("AAAA"),
            Self::Loc => Some("LOC"),
            Self::Srv => Some("SRV"),
            Self::Naptr => Some("NAPTR"),
            Self::Kx => Some("KX"),
            Self::Cert => Some("CERT"),
            Self::Dname => Some("DNAME"),
            Self::Opt => Some("OPT"),
            Self::Apl => Some("APL"),
            Self::Ds => Some("DS"),
            Self::Sshfp => Some("SSHFP"),
            Self::Ipseckey => Some("IPSECKEY"),
            Self::Rrsig => Some("RRSIG"),
            Self::Nsec => Some("NSEC"),
            Self::Dnskey => Some("DNSKEY"),
            Self::Dhcid => Some("DHCID"),
            Self::Nsec3 => Some("NSEC3"),
            Self::Nsec3param => Some("NSEC3PARAM"),
            Self::Tlsa => Some("TLSA"),
            Self::Smimea => Some("SMIMEA"),
            Self::Hip => Some("HIP"),
            Self::Cds => Some("CDS"),
            Self::Cdnskey => Some("CDNSKEY"),
            Self::Openpgpkey => Some("OPENPGPKEY"),
            Self::Csync => Some("CSYNC"),
            Self::Zonemd => Some("ZONEMD"),
            Self::Svcb => Some("SVCB"),
            Self::Https => Some("HTTPS"),
            Self::Spf => Some("SPF"),
            Self::Tkey => Some("TKEY"),
            Self::Tsig => Some("TSIG"),
            Self::Ixfr => Some("IXFR"),
            Self::Axfr => Some("AXFR"),
            Self::Any => Some("ANY"),
            Self::Caa => Some("CAA"),
            Self::Ta => Some("TA"),
            Self::Dlv => Some("DLV"),
            Self::Unknown(_) => None,
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "TYPE{}", self.code()),
        }
    }
}

impl fmt::Debug for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code() {
        for code in 0..=u16::MAX {
            assert_eq!(RecordType::from_code(code).code(), code);
        }
    }
}
