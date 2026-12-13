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
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ClassCode(u16);

impl ClassCode {
    /// The [`ClassCode`] for the provided code.
    pub const fn from_code(code: u16) -> Self {
        Self(code)
    }

    /// The integer code of this class.
    pub const fn code(self) -> u16 {
        self.0
    }

    /// The Internet class, RFC 1035.
    pub const IN: Self = Self(1);
    /// The CSNET class, RFC 1035.
    pub const CSNET: Self = Self(2);
    /// The CHAOS class, RFC 1035.
    pub const CHAOS: Self = Self(3);
    /// The Hesiod class, RFC 1035.
    pub const HESIOD: Self = Self(4);
    /// The `NONE` class, RFC 2136.
    pub const NONE: Self = Self(254);
    /// Any class, RFC 1035.
    pub const ANY: Self = Self(255);

    /// The name of this class, or `None` if this code has no name here.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::IN => Some("IN"),
            Self::CSNET => Some("CSNET"),
            Self::CHAOS => Some("CHAOS"),
            Self::HESIOD => Some("HESIOD"),
            Self::NONE => Some("NONE"),
            Self::ANY => Some("ANY"),
            _ => None,
        }
    }
}

impl fmt::Display for ClassCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "CLASS{}", self.0),
        }
    }
}

impl fmt::Debug for ClassCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
