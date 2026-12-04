//! Conversion from Rust types into bind parameters.

use std::borrow::Cow;

use bytes::Bytes;

use super::Value;
use crate::types::OracleString;

/// A bind parameter, borrowed from the caller where possible.
///
/// Text and binary data are kept as borrowed slices and written straight into
/// the request buffer; other values are converted into a [`Value`].
#[derive(Debug, Clone)]
pub enum BindValue<'a> {
    /// Borrowed text, bound as VARCHAR2
    Str(&'a str),
    /// Borrowed bytes, bound as RAW
    Bytes(&'a [u8]),
    /// Any other value
    Value(Cow<'a, Value>),
}

impl BindValue<'_> {
    /// SQL NULL
    pub const NULL: BindValue<'static> = BindValue::Value(Cow::Owned(Value::Null));

    /// Borrow this bind value as a [`Value`]-like view.
    ///
    /// Returns `None` for the borrowed text/bytes variants.
    #[must_use]
    pub fn as_value(&self) -> Option<&Value> {
        match self {
            BindValue::Value(v) => Some(v),
            BindValue::Str(_) | BindValue::Bytes(_) => None,
        }
    }
}

/// A type that can be used as a bind parameter.
///
/// ```rust,no_run
/// # async fn example(conn: oracle_rs::Connection) -> oracle_rs::Result<()> {
/// let name = String::from("Alice");
/// conn.execute(
///     "INSERT INTO users (id, name) VALUES (:1, :2)",
///     &[&1, &name.as_str()], // `&str` is bound without copying
/// )
/// .await?;
/// # Ok(())
/// # }
/// ```
pub trait ToSql {
    /// Produce the bind value.
    fn to_sql(&self) -> BindValue<'_>;
}

impl<T: ToSql + ?Sized> ToSql for &T {
    fn to_sql(&self) -> BindValue<'_> {
        (**self).to_sql()
    }
}

impl ToSql for Value {
    fn to_sql(&self) -> BindValue<'_> {
        BindValue::Value(Cow::Borrowed(self))
    }
}

impl ToSql for str {
    fn to_sql(&self) -> BindValue<'_> {
        BindValue::Str(self)
    }
}

impl ToSql for String {
    fn to_sql(&self) -> BindValue<'_> {
        BindValue::Str(self)
    }
}

impl ToSql for OracleString {
    fn to_sql(&self) -> BindValue<'_> {
        BindValue::Str(self)
    }
}

impl ToSql for [u8] {
    fn to_sql(&self) -> BindValue<'_> {
        BindValue::Bytes(self)
    }
}

impl ToSql for Vec<u8> {
    fn to_sql(&self) -> BindValue<'_> {
        BindValue::Bytes(self)
    }
}

impl ToSql for Bytes {
    fn to_sql(&self) -> BindValue<'_> {
        BindValue::Bytes(self)
    }
}

impl<T: ToSql> ToSql for Option<T> {
    fn to_sql(&self) -> BindValue<'_> {
        match self {
            Some(v) => v.to_sql(),
            None => BindValue::NULL,
        }
    }
}

macro_rules! to_sql_via_value {
    ($($t:ty),*) => {$(
        impl ToSql for $t {
            fn to_sql(&self) -> BindValue<'_> {
                BindValue::Value(Cow::Owned(Value::from(self.clone())))
            }
        }
    )*};
}

to_sql_via_value!(
    i8, i16, i32, i64, u8, u16, u32, f32, f64, bool,
    chrono::NaiveDateTime, chrono::NaiveDate,
    crate::types::OracleNumber, crate::types::OracleDate, crate::types::OracleTimestamp,
    serde_json::Value
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn str_is_borrowed() {
        let s = String::from("hello");
        match s.as_str().to_sql() {
            BindValue::Str(b) => assert_eq!(b.as_ptr(), s.as_ptr()),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn option_none_is_null() {
        assert!(matches!(
            None::<i32>.to_sql().as_value(),
            Some(Value::Null)
        ));
    }
}
