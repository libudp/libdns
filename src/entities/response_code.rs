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

/// The response code of a [`Message`], as defined in RFC 2929.
///
/// [`Message`]: crate::entities::Message
#[repr(u16)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum ResponseCode {
    /// The `NoError` response code (0), as defined in RFC 1035.
    #[default]
    Noerror = 0,
    /// The `FormErr` response code (1), as defined in RFC 1035.
    Formerr = 1,
    /// The `ServFail` response code (2), as defined in RFC 1035.
    Servfail = 2,
    /// The `NXDomain` response code (3), as defined in RFC 1035.
    Nxdomain = 3,
    /// The `NotImp` response code (4), as defined in RFC 1035.
    Notimp = 4,
    /// The `Refused` response code (5), as defined in RFC 1035.
    Refused = 5,
    /// The `YXDomain` response code (6), as defined in RFC 2136.
    Yxdomain = 6,
    /// The `YXRRSet` response code (7), as defined in RFC 2136.
    Yxrrset = 7,
    /// The `NXRRSet` response code (8), as defined in RFC 2136.
    Nxrrset = 8,
    /// The `NotAuth` response code (9), as defined in RFC 2136.
    Notauth = 9,
    /// The `NotZone` response code (10), as defined in RFC 2136.
    Notzone = 10,
    /// The `DSOTYPENI` response code (11), as defined in RFC 8490.
    Dsotypeni = 11,
    /// The `BADVERS` response code (16), as defined in RFC 6891.
    Badvers = 16,
    /// The `BADKEY` response code (17), as defined in RFC 2845.
    Badkey = 17,
    /// The `BADTIME` response code (18), as defined in RFC 2845.
    Badtime = 18,
    /// The `BADMODE` response code (19), as defined in RFC 2930.
    Badmode = 19,
    /// The `BADNAME` response code (20), as defined in RFC 2930.
    Badname = 20,
    /// The `BADALG` response code (21), as defined in RFC 2930.
    Badalg = 21,
    /// The `BADTRUNC` response code (22), as defined in RFC 4635.
    Badtrunc = 22,
    /// The `BADCOOKIE` response code (23), as defined in RFC 7873.
    Badcookie = 23,
    /// A response code that has no variant here.
    Unknown(u16),
}

impl ResponseCode {
    /// The [`ResponseCode`] for the provided code.
    pub const fn from_code(code: u16) -> Self {
        match code {
            0 => Self::Noerror,
            1 => Self::Formerr,
            2 => Self::Servfail,
            3 => Self::Nxdomain,
            4 => Self::Notimp,
            5 => Self::Refused,
            6 => Self::Yxdomain,
            7 => Self::Yxrrset,
            8 => Self::Nxrrset,
            9 => Self::Notauth,
            10 => Self::Notzone,
            11 => Self::Dsotypeni,
            16 => Self::Badvers,
            17 => Self::Badkey,
            18 => Self::Badtime,
            19 => Self::Badmode,
            20 => Self::Badname,
            21 => Self::Badalg,
            22 => Self::Badtrunc,
            23 => Self::Badcookie,
            _ => Self::Unknown(code),
        }
    }

    /// The integer code of this response code.
    pub const fn code(self) -> u16 {
        match self {
            Self::Noerror => 0,
            Self::Formerr => 1,
            Self::Servfail => 2,
            Self::Nxdomain => 3,
            Self::Notimp => 4,
            Self::Refused => 5,
            Self::Yxdomain => 6,
            Self::Yxrrset => 7,
            Self::Nxrrset => 8,
            Self::Notauth => 9,
            Self::Notzone => 10,
            Self::Dsotypeni => 11,
            Self::Badvers => 16,
            Self::Badkey => 17,
            Self::Badtime => 18,
            Self::Badmode => 19,
            Self::Badname => 20,
            Self::Badalg => 21,
            Self::Badtrunc => 22,
            Self::Badcookie => 23,
            Self::Unknown(code) => code,
        }
    }

    /// The message which further explains the reason for this response code's occurrence.
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Noerror => "No Error",
            Self::Formerr => "Format Error",
            Self::Servfail => "Server Failure",
            Self::Nxdomain => "Non-Existent Domain",
            Self::Notimp => "Not Implemented",
            Self::Refused => "Query Refused",
            Self::Yxdomain => "Name Exists when it should not",
            Self::Yxrrset => "RR Set Exists when it should not",
            Self::Nxrrset => "RR Set that should exist does not",
            Self::Notauth => "Server Not Authoritative for zone",
            Self::Notzone => "Name not contained in zone",
            Self::Dsotypeni => "DSO-TYPE Not Implemented",
            Self::Badvers => "Bad OPT Version",
            Self::Badkey => "Key not recognized",
            Self::Badtime => "Signature out of time window",
            Self::Badmode => "Bad TKEY Mode",
            Self::Badname => "Duplicate key name",
            Self::Badalg => "Algorithm not supported",
            Self::Badtrunc => "Bad Truncation",
            Self::Badcookie => "Bad/missing Server Cookie",
            Self::Unknown(_) => "Unknown code",
        }
    }

    /// The name of this response code, or `None` if this code has no name here.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::Noerror => Some("NOERROR"),
            Self::Formerr => Some("FORMERR"),
            Self::Servfail => Some("SERVFAIL"),
            Self::Nxdomain => Some("NXDOMAIN"),
            Self::Notimp => Some("NOTIMP"),
            Self::Refused => Some("REFUSED"),
            Self::Yxdomain => Some("YXDOMAIN"),
            Self::Yxrrset => Some("YXRRSET"),
            Self::Nxrrset => Some("NXRRSET"),
            Self::Notauth => Some("NOTAUTH"),
            Self::Notzone => Some("NOTZONE"),
            Self::Dsotypeni => Some("DSOTYPENI"),
            Self::Badvers => Some("BADVERS"),
            Self::Badkey => Some("BADKEY"),
            Self::Badtime => Some("BADTIME"),
            Self::Badmode => Some("BADMODE"),
            Self::Badname => Some("BADNAME"),
            Self::Badalg => Some("BADALG"),
            Self::Badtrunc => Some("BADTRUNC"),
            Self::Badcookie => Some("BADCOOKIE"),
            Self::Unknown(_) => None,
        }
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "RCODE{}", self.code()),
        }
    }
}

impl fmt::Debug for ResponseCode {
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
            assert_eq!(ResponseCode::from_code(code).code(), code);
        }
    }
}
