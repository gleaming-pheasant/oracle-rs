//! Handling of secret material (passwords).
//!
//! [`Password`] owns its bytes, wipes them with [`zeroize`] when dropped, and never
//! prints its contents through `Debug` or `Display`.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A password or other short secret.
///
/// The memory is overwritten with zeros when the value is dropped, and `Debug`
/// output is redacted, so a `Password` can live in a configuration struct
/// without leaking into logs.
///
/// ```
/// use oracle_rs::Password;
///
/// let password = Password::from("tiger");
/// assert_eq!(format!("{password:?}"), "Password(<redacted>)");
/// assert_eq!(password.expose(), "tiger");
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Password(String);

impl Password {
    /// Create a new password from anything that can become a `String`.
    ///
    /// The `String` is moved into the `Password`, so no extra copy of the
    /// secret is left behind.
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Borrow the secret as a string slice.
    ///
    /// Avoid copying the returned slice into long-lived, non-zeroized storage.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Borrow the secret as bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns `true` if the password is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Copy the secret into a zeroizing byte buffer.
    #[allow(dead_code)]
    pub(crate) fn to_zeroizing_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.as_bytes().to_vec())
    }
}

impl Zeroize for Password {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Password {}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

impl From<String> for Password {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Password {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<&String> for Password {
    fn from(s: &String) -> Self {
        Self(s.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let p = Password::from("hunter2");
        assert!(!format!("{p:?}").contains("hunter2"));
    }

    #[test]
    fn zeroize_clears() {
        let mut p = Password::from("hunter2");
        p.zeroize();
        assert!(p.is_empty());
    }
}
