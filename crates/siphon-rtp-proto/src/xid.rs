//! The lawful-interception task identifier carried on the control wire.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A 16-byte lawful-interception task identifier (XID), provisioned over X1 and carried opaquely in
/// every X2/X3 PDU header (ETSI TS 103 221-2 §5.2.7).
///
/// On the JSON control wire it is a UUID string, which is the form an X1 provisioning system hands
/// out and an operator pastes. Dashes are optional on input; output is always canonical, so a
/// round-trip normalises. The engine attaches no meaning to the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Xid([u8; 16]);

impl Xid {
    /// Wrap 16 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The raw bytes, as they go on the wire.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Whether this is the all-zero XID. Only a keepalive PDU may carry one, so an all-zero XID on
    /// an interception request is a provisioning error rather than a valid task.
    #[must_use]
    pub fn is_nil(&self) -> bool {
        self.0 == [0u8; 16]
    }
}

/// Why an XID string could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XidParseError;

impl fmt::Display for XidParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "expected a 16-byte XID as 32 hexadecimal digits, optionally dash-separated"
        )
    }
}

impl std::error::Error for XidParseError {}

impl FromStr for Xid {
    type Err = XidParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0u8; 16];
        let mut digits = text.chars().filter(|character| *character != '-');
        for byte in &mut bytes {
            let high = digits.next().ok_or(XidParseError)?;
            let low = digits.next().ok_or(XidParseError)?;
            let high = high.to_digit(16).ok_or(XidParseError)?;
            let low = low.to_digit(16).ok_or(XidParseError)?;
            // Both digits are < 16, so the combination is always a valid byte.
            *byte = ((high << 4) | low) as u8;
        }
        // Trailing characters mean the caller passed something longer than an XID; refuse rather
        // than silently truncate a mis-pasted identifier.
        if digits.next().is_some() {
            return Err(XidParseError);
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for Xid {
    /// Canonical dashed UUID form (8-4-4-4-12).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                write!(formatter, "-")?;
            }
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for Xid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Xid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}
