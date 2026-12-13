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

/// The class of a [`Record`] or a [`Question`], as defined in RFC 1035.
///
/// [`Record`]: crate::entities::Record
/// [`Question`]: crate::entities::Question
#[repr(u16)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ClassCode {
    /// The Internet class, RFC 1035.
    In = 1,
    /// The CSNET class, RFC 1035.
    Csnet = 2,
    /// The CHAOS class, RFC 1035.
    Chaos = 3,
    /// The Hesiod class, RFC 1035.
    Hesiod = 4,
    /// The `NONE` class, RFC 2136.
    None = 254,
    /// Any class, RFC 1035.
    Any = 255,
    /// A class that has no variant here.
    Unknown(u16),
}

impl ClassCode {
    /// The [`ClassCode`] for the provided code.
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::In,
            2 => Self::Csnet,
            3 => Self::Chaos,
            4 => Self::Hesiod,
            254 => Self::None,
            255 => Self::Any,
            _ => Self::Unknown(code),
        }
    }

    /// The integer code of this class.
    pub const fn code(self) -> u16 {
        match self {
            Self::In => 1,
            Self::Csnet => 2,
            Self::Chaos => 3,
            Self::Hesiod => 4,
            Self::None => 254,
            Self::Any => 255,
            Self::Unknown(code) => code,
        }
    }

    /// The name of this class, or `None` if this code has no name here.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::In => Some("IN"),
            Self::Csnet => Some("CSNET"),
            Self::Chaos => Some("CHAOS"),
            Self::Hesiod => Some("HESIOD"),
            Self::None => Some("NONE"),
            Self::Any => Some("ANY"),
            Self::Unknown(_) => None,
        }
    }
}

impl fmt::Display for ClassCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "CLASS{}", self.code()),
        }
    }
}

impl fmt::Debug for ClassCode {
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
            assert_eq!(ClassCode::from_code(code).code(), code);
        }
    }
}
