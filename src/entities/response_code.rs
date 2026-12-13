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
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ResponseCode(u16);

impl ResponseCode {
    /// The [`ResponseCode`] for the provided code.
    pub const fn from_code(code: u16) -> Self {
        Self(code)
    }

    /// The integer code of this response code.
    pub const fn code(self) -> u16 {
        self.0
    }

    /// The `NoError` response code (0), as defined in RFC 1035.
    pub const NOERROR: Self = Self(0);
    /// The `FormErr` response code (1), as defined in RFC 1035.
    pub const FORMERR: Self = Self(1);
    /// The `ServFail` response code (2), as defined in RFC 1035.
    pub const SERVFAIL: Self = Self(2);
    /// The `NXDomain` response code (3), as defined in RFC 1035.
    pub const NXDOMAIN: Self = Self(3);
    /// The `NotImp` response code (4), as defined in RFC 1035.
    pub const NOTIMP: Self = Self(4);
    /// The `Refused` response code (5), as defined in RFC 1035.
    pub const REFUSED: Self = Self(5);
    /// The `YXDomain` response code (6), as defined in RFC 2136.
    pub const YXDOMAIN: Self = Self(6);
    /// The `YXRRSet` response code (7), as defined in RFC 2136.
    pub const YXRRSET: Self = Self(7);
    /// The `NXRRSet` response code (8), as defined in RFC 2136.
    pub const NXRRSET: Self = Self(8);
    /// The `NotAuth` response code (9), as defined in RFC 2136.
    pub const NOTAUTH: Self = Self(9);
    /// The `NotZone` response code (10), as defined in RFC 2136.
    pub const NOTZONE: Self = Self(10);
    /// The `DSOTYPENI` response code (11), as defined in RFC 8490.
    pub const DSOTYPENI: Self = Self(11);
    /// The `BADVERS` response code (16), as defined in RFC 6891.
    pub const BADVERS: Self = Self(16);
    /// The `BADKEY` response code (17), as defined in RFC 2845.
    pub const BADKEY: Self = Self(17);
    /// The `BADTIME` response code (18), as defined in RFC 2845.
    pub const BADTIME: Self = Self(18);
    /// The `BADMODE` response code (19), as defined in RFC 2930.
    pub const BADMODE: Self = Self(19);
    /// The `BADNAME` response code (20), as defined in RFC 2930.
    pub const BADNAME: Self = Self(20);
    /// The `BADALG` response code (21), as defined in RFC 2930.
    pub const BADALG: Self = Self(21);
    /// The `BADTRUNC` response code (22), as defined in RFC 4635.
    pub const BADTRUNC: Self = Self(22);
    /// The `BADCOOKIE` response code (23), as defined in RFC 7873.
    pub const BADCOOKIE: Self = Self(23);

    /// The message which further explains the reason for this response code's occurrence.
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::NOERROR => "No Error",
            Self::FORMERR => "Format Error",
            Self::SERVFAIL => "Server Failure",
            Self::NXDOMAIN => "Non-Existent Domain",
            Self::NOTIMP => "Not Implemented",
            Self::REFUSED => "Query Refused",
            Self::YXDOMAIN => "Name Exists when it should not",
            Self::YXRRSET => "RR Set Exists when it should not",
            Self::NXRRSET => "RR Set that should exist does not",
            Self::NOTAUTH => "Server Not Authoritative for zone",
            Self::NOTZONE => "Name not contained in zone",
            Self::DSOTYPENI => "DSO-TYPE Not Implemented",
            Self::BADVERS => "Bad OPT Version",
            Self::BADKEY => "Key not recognized",
            Self::BADTIME => "Signature out of time window",
            Self::BADMODE => "Bad TKEY Mode",
            Self::BADNAME => "Duplicate key name",
            Self::BADALG => "Algorithm not supported",
            Self::BADTRUNC => "Bad Truncation",
            Self::BADCOOKIE => "Bad/missing Server Cookie",
            _ => "Unknown code",
        }
    }

    /// The name of this response code, or `None` if this code has no name here.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::NOERROR => Some("NOERROR"),
            Self::FORMERR => Some("FORMERR"),
            Self::SERVFAIL => Some("SERVFAIL"),
            Self::NXDOMAIN => Some("NXDOMAIN"),
            Self::NOTIMP => Some("NOTIMP"),
            Self::REFUSED => Some("REFUSED"),
            Self::YXDOMAIN => Some("YXDOMAIN"),
            Self::YXRRSET => Some("YXRRSET"),
            Self::NXRRSET => Some("NXRRSET"),
            Self::NOTAUTH => Some("NOTAUTH"),
            Self::NOTZONE => Some("NOTZONE"),
            Self::DSOTYPENI => Some("DSOTYPENI"),
            Self::BADVERS => Some("BADVERS"),
            Self::BADKEY => Some("BADKEY"),
            Self::BADTIME => Some("BADTIME"),
            Self::BADMODE => Some("BADMODE"),
            Self::BADNAME => Some("BADNAME"),
            Self::BADALG => Some("BADALG"),
            Self::BADTRUNC => Some("BADTRUNC"),
            Self::BADCOOKIE => Some("BADCOOKIE"),
            _ => None,
        }
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "RCODE{}", self.0),
        }
    }
}

impl fmt::Debug for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
