//! Byte sizes: parsing `"50MiB"` and printing `1.2 MiB`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(pub u64);

const UNITS: [(&str, u64); 5] = [
    ("TiB", 1 << 40),
    ("GiB", 1 << 30),
    ("MiB", 1 << 20),
    ("KiB", 1 << 10),
    ("B", 1),
];

impl ByteSize {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (num, unit) = s.split_at(split);
        let n: u64 = num.parse().ok()?;
        let unit = unit.trim();
        let mult = if unit.is_empty() {
            1
        } else {
            UNITS.iter().find(|(u, _)| *u == unit)?.1
        };
        n.checked_mul(mult).map(ByteSize)
    }

    /// Exact form used when writing settings back, e.g. `50MiB`.
    pub fn exact(&self) -> String {
        for (u, m) in UNITS {
            if self.0 != 0 && self.0.is_multiple_of(m) {
                return format!("{}{u}", self.0 / m);
            }
        }
        format!("{}B", self.0)
    }
}

/// Human-readable size with one decimal, e.g. `1.2 MiB`.
pub fn human(bytes: u64) -> String {
    for (u, m) in UNITS {
        if bytes >= m && m > 1 {
            // Precision loss is irrelevant for display.
            #[allow(clippy::cast_precision_loss)]
            let v = bytes as f64 / m as f64;
            return format!("{v:.1} {u}");
        }
    }
    format!("{bytes} B")
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&human(self.0))
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.exact())
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        ByteSize::parse(&s).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid size {s:?} (expected e.g. \"50MiB\"; units: B, KiB, MiB, GiB, TiB)"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sizes() {
        assert_eq!(ByteSize::parse("50MiB"), Some(ByteSize(50 << 20)));
        assert_eq!(ByteSize::parse("1 GiB"), Some(ByteSize(1 << 30)));
        assert_eq!(ByteSize::parse("12"), Some(ByteSize(12)));
        assert_eq!(ByteSize::parse("1MB"), None);
        assert_eq!(ByteSize::parse("x"), None);
        assert_eq!(ByteSize(50 << 20).exact(), "50MiB");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(10), "10 B");
    }
}
