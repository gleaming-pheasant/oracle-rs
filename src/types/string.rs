//! A cheaply-clonable, UTF-8 validated string that can share the network buffer
//! it was decoded from.

use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

use bytes::Bytes;

/// An immutable UTF-8 string backed by [`Bytes`].
///
/// Strings decoded from query results are slices of the packet buffer they
/// arrived in: decoding does not allocate, and cloning only bumps a reference
/// count. `OracleString` dereferences to [`str`], so it can be used anywhere a
/// `&str` is expected.
///
/// Because the string shares the receive buffer, keeping a small
/// `OracleString` alive keeps the whole packet alive. Call
/// [`to_string`](ToString::to_string) or [`OracleString::detach`] if you need to
/// keep a value for a long time.
#[derive(Clone, Default)]
pub struct OracleString(Bytes);

impl OracleString {
    /// Create an empty string.
    #[must_use]
    pub const fn new() -> Self {
        Self(Bytes::new())
    }

    /// Create a string from a `'static` string slice without allocating.
    #[must_use]
    pub const fn from_static(s: &'static str) -> Self {
        Self(Bytes::from_static(s.as_bytes()))
    }

    /// Wrap UTF-8 bytes without copying.
    ///
    /// # Errors
    ///
    /// Returns the original bytes if they are not valid UTF-8.
    pub fn from_utf8(bytes: Bytes) -> Result<Self, Bytes> {
        if std::str::from_utf8(&bytes).is_ok() {
            Ok(Self(bytes))
        } else {
            Err(bytes)
        }
    }

    /// Wrap bytes, replacing invalid UTF-8 sequences with U+FFFD.
    ///
    /// Valid input (the common case) is not copied.
    #[must_use]
    pub fn from_utf8_lossy(bytes: Bytes) -> Self {
        match std::str::from_utf8(&bytes) {
            Ok(_) => Self(bytes),
            Err(_) => Self::from(String::from_utf8_lossy(&bytes).into_owned()),
        }
    }

    /// Borrow as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // SAFETY-free: every constructor validates UTF-8, so this cannot fail.
        // Use the checked conversion anyway; it is cheap and keeps the type sound
        // without `unsafe`.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// The underlying bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Convert into the underlying [`Bytes`].
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    /// Copy the string into its own allocation, releasing the shared packet buffer.
    #[must_use]
    pub fn detach(&self) -> Self {
        Self(Bytes::copy_from_slice(&self.0))
    }
}

impl Deref for OracleString {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for OracleString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for OracleString {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<str> for OracleString {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for OracleString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for OracleString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl PartialEq for OracleString {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for OracleString {}

impl PartialEq<str> for OracleString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for OracleString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for OracleString {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

impl PartialOrd for OracleString {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OracleString {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for OracleString {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl From<String> for OracleString {
    fn from(s: String) -> Self {
        Self(Bytes::from(s.into_bytes()))
    }
}

impl From<&str> for OracleString {
    fn from(s: &str) -> Self {
        Self(Bytes::copy_from_slice(s.as_bytes()))
    }
}

impl From<&String> for OracleString {
    fn from(s: &String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<OracleString> for String {
    fn from(s: OracleString) -> Self {
        s.as_str().to_owned()
    }
}

impl From<OracleString> for Bytes {
    fn from(s: OracleString) -> Self {
        s.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_buffer() {
        let packet = Bytes::from_static(b"xxhelloxx");
        let s = OracleString::from_utf8(packet.slice(2..7)).unwrap_or_default();
        assert_eq!(s, "hello");
        assert_eq!(s.as_bytes().as_ptr(), packet[2..].as_ptr());
    }

    #[test]
    fn rejects_invalid_utf8() {
        assert!(OracleString::from_utf8(Bytes::from_static(&[0xff, 0xfe])).is_err());
        assert_eq!(
            OracleString::from_utf8_lossy(Bytes::from_static(&[b'a', 0xff])).as_str(),
            "a\u{fffd}"
        );
    }
}
